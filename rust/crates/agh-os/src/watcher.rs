//! Notifications about changed files.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agh_base::quote::quote;
use agh_base::{Error, ResultExt as _, Sentinel};
use notify::event::ModifyKind;
use notify::{Config, Event, EventKind, EventKindMask, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::Mutex;
use tokio::sync::mpsc;

use crate::errno::{SystemError, path_error};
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
/// contains itself.  All paths are absolute.
type Files = HashMap<PathBuf, HashSet<PathBuf>>;

/// The watcher that uses the operating system.
pub struct OsWatcher {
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
        let path = absolute(path);
        let dir = if meta.is_dir() { &path } else { parent(&path) };

        // Don't hold the lock of the files while the watcher works: it may wait
        // for the thread that runs the handler.
        self.files
            .lock()
            .entry(dir.to_owned())
            .or_default()
            .insert(path.clone());

        let mut watcher = self.watcher.lock();
        let watcher = watcher.as_mut().ok_or(ERR_CLOSED);

        watcher
            .map_err(Error::from)
            .and_then(|w| {
                w.watch(dir, RecursiveMode::NonRecursive)
                    .map_err(convert_error)
            })
            .with_context(|| format!("adding {}", quote(dir.as_os_str().as_encoded_bytes())))
    }

    fn remove_path(&self, path: &Path) -> Result<(), Error> {
        let path = absolute(path);
        let dir = {
            let mut files = self.files.lock();
            let dir = if files.contains_key(&path) {
                path.as_path()
            } else {
                parent(&path)
            };

            let Some(names) = files.get_mut(dir) else {
                return Ok(());
            };

            if !names.remove(&path) || !names.is_empty() {
                return Ok(());
            }

            files.remove(dir);

            dir
        };

        let mut watcher = self.watcher.lock();
        let Some(watcher) = watcher.as_mut() else {
            return Ok(());
        };

        watcher
            .unwatch(dir)
            .map_err(|err| match err.kind {
                notify::ErrorKind::WatchNotFound => {
                    let text = format!("{ERR_NON_EXISTENT_WATCH}: {}", dir.display());

                    Error::wrap(text, ERR_NON_EXISTENT_WATCH)
                }
                _ => convert_error(err),
            })
            .with_context(|| format!("removing {}", quote(dir.as_os_str().as_encoded_bytes())))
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
            files
                .get(path)
                .or_else(|| files.get(parent(path)))
                .is_some_and(|names| names.contains(path))
        })
}

fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_owned())
}

fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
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
