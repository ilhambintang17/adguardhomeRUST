//! Notifications about changed files.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::Path;
use std::sync::Arc;

use agh_base::quote::quote;
use agh_base::{Error, ResultExt as _, Sentinel};
use notify::event::ModifyKind;
use notify::{Config, Event, EventKind, EventKindMask, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::errno::{SystemError, path_error};
use crate::fs;
use crate::log::{self, KEY_ERROR, Logger};

/// The prefix of the errors of the [`OsWatcher`].
const ERR_PREFIX: &str = "os_watcher";

const ERR_CLOSED: Sentinel = Sentinel::new("fsnotify: watcher already closed");

const ERR_NON_EXISTENT_WATCH: Sentinel = Sentinel::new("fsnotify: can't remove non-existent watch");

/// Tracks changes of files.
pub trait FsWatcher: Send + Sync {
    /// Returns the channel with an item for each batch of changes, or `None` if
    /// it was already taken or if there will be no changes.  The channel is
    /// closed when the watcher is shut down.
    fn events(&self) -> Option<mpsc::Receiver<()>>;

    /// Starts to track a file or a directory.  It is not an error if it is
    /// already tracked.
    fn add(&self, path: &Path) -> Result<(), Error>;

    /// Stops to track a file or a directory.  It is not an error if it isn't
    /// tracked.
    fn remove(&self, path: &Path) -> Result<(), Error>;

    /// Stops the watcher.
    fn shutdown(&self);
}

/// The tracked files by the directory that contains them.  A tracked directory
/// contains itself.  As in the original, the names are the strings that were
/// added, and the names of events have to be equal to them byte by byte.
type Files = HashMap<OsString, HashSet<OsString>>;

/// The watcher that uses the operating system.
pub struct OsWatcher {
    /// Its lock is held during a whole change, so that the list of files and the
    /// watches agree.  The handler of events must never take it.
    watcher: Mutex<Option<RecommendedWatcher>>,
    files: Arc<Mutex<Files>>,
    events: Mutex<Option<mpsc::Receiver<()>>>,
}

impl OsWatcher {
    /// Creates a watcher that doesn't track anything yet.
    pub fn new(l: Logger) -> Result<Self, Error> {
        let files = Arc::new(Mutex::new(Files::new()));

        // One place is enough: if there is an unread item, it also stands for
        // the changes after it.
        let (tx, rx) = mpsc::channel(1);

        let handler = {
            let files = Arc::clone(&files);

            move |event: notify::Result<Event>| match event {
                Ok(event) if is_tracked(&files.lock(), &event) => {
                    if let Err(mpsc::error::TrySendError::Full(())) = tx.try_send(()) {
                        log::debug!(l, "events buffer is full");
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    log::error!(l, "handling error", KEY_ERROR => %convert_error(err));
                }
            }
        };

        let conf = Config::default().with_event_kinds(EventKindMask::CORE);
        let watcher = RecommendedWatcher::new(handler, conf)
            .map_err(convert_error)
            .context("creating watcher")
            .context(ERR_PREFIX)?;

        Ok(Self {
            watcher: Mutex::new(Some(watcher)),
            files,
            events: Mutex::new(Some(rx)),
        })
    }

    fn add_path(&self, path: &Path) -> Result<(), Error> {
        let shown = path.display().to_string();
        let meta = path
            .metadata()
            .map_err(path_error("stat", path))
            .with_context(|| format!("checking file {}", quote(&shown)))?;

        // Watch the directory and not the file, since many programs replace
        // files instead of writing to them.
        let name = path.as_os_str().to_owned();
        let dir = if meta.is_dir() {
            name.clone()
        } else {
            go_dir(&name)
        };

        let mut watcher = self.watcher.lock();

        // The handler of events takes this lock too, and the watcher may wait
        // for its thread, so don't hold it any longer.
        self.files
            .lock()
            .entry(dir.clone())
            .or_default()
            .insert(name);

        let watcher = watcher.as_mut().ok_or(ERR_CLOSED);

        watcher
            .map_err(Error::from)
            .and_then(|w| {
                w.watch(Path::new(&go_clean(&dir)), RecursiveMode::NonRecursive)
                    .map_err(convert_error)
            })
            .with_context(|| format!("adding {}", quote(dir.as_encoded_bytes())))
    }

    fn remove_path(&self, path: &Path) -> Result<(), Error> {
        let name = path.as_os_str();
        let mut watcher = self.watcher.lock();
        let dir = {
            let mut files = self.files.lock();
            let dir = if files.contains_key(name) {
                name.to_owned()
            } else {
                go_dir(name)
            };

            let Some(names) = files.get_mut(&dir) else {
                return Ok(());
            };

            if !names.remove(name) || !names.is_empty() {
                return Ok(());
            }

            files.remove(&dir);

            dir
        };

        let Some(watcher) = watcher.as_mut() else {
            return Ok(());
        };

        let watched = go_clean(&dir);
        watcher
            .unwatch(Path::new(&watched))
            .map_err(|err| match err.kind {
                notify::ErrorKind::WatchNotFound => {
                    let text = format!(
                        "{ERR_NON_EXISTENT_WATCH}: {}",
                        Path::new(&watched).display()
                    );

                    Error::wrap(text, ERR_NON_EXISTENT_WATCH)
                }
                _ => convert_error(err),
            })
            .with_context(|| format!("removing {}", quote(dir.as_encoded_bytes())))
    }
}

impl FsWatcher for OsWatcher {
    fn events(&self) -> Option<mpsc::Receiver<()>> {
        self.events.lock().take()
    }

    fn add(&self, path: &Path) -> Result<(), Error> {
        self.add_path(path).context(ERR_PREFIX)
    }

    fn remove(&self, path: &Path) -> Result<(), Error> {
        self.remove_path(path).context(ERR_PREFIX)
    }

    fn shutdown(&self) {
        let watcher = self.watcher.lock().take();

        // Dropping the watcher drops the handler, which closes the channel.
        drop(watcher);
    }
}

/// Reports whether the event is about a change of a tracked file.
fn is_tracked(files: &Files, event: &Event) -> bool {
    let is_change = matches!(
        event.kind,
        EventKind::Create(_)
            | EventKind::Remove(_)
            | EventKind::Modify(ModifyKind::Any | ModifyKind::Data(_) | ModifyKind::Name(_))
    );

    is_change
        && event.paths.iter().any(|path| {
            let name = event_name(path);

            files
                .get(&name)
                .or_else(|| files.get(&go_dir(&name)))
                .is_some_and(|names| names.contains(&name))
        })
}

/// Returns the name that the original has for the path of an event: the watched
/// directory, a slash, and the name of the file, also if the directory is `/`.
fn event_name(path: &Path) -> OsString {
    match (path.parent(), path.file_name()) {
        (Some(dir), Some(file)) if dir == Path::new("/") => {
            let mut name = OsString::from("//");
            name.push(file);

            name
        }
        _ => path.as_os_str().to_owned(),
    }
}

fn go_clean(path: &OsStr) -> OsString {
    OsString::from_vec(fs::clean(path.as_bytes()))
}

fn go_dir(path: &OsStr) -> OsString {
    OsString::from_vec(fs::dir(path.as_bytes()))
}

fn convert_error(err: notify::Error) -> Error {
    match err.kind {
        notify::ErrorKind::Io(err) => SystemError(err).into(),
        notify::ErrorKind::MaxFilesWatch => SystemError::from(nix::errno::Errno::ENOSPC).into(),
        _ => Error::msg(err.to_string()),
    }
}

/// The watcher that tracks nothing, for systems where this doesn't work.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmptyWatcher;

impl FsWatcher for EmptyWatcher {
    fn events(&self) -> Option<mpsc::Receiver<()>> {
        None
    }

    fn add(&self, _: &Path) -> Result<(), Error> {
        Ok(())
    }

    fn remove(&self, _: &Path) -> Result<(), Error> {
        Ok(())
    }

    fn shutdown(&self) {}
}
