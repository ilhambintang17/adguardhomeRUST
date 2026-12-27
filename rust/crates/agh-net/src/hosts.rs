//! The hosts files of the system, kept up to date.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use agh_base::Error;
use agh_base::hostsfile::{DefaultStorage, parse};
use agh_base::netip::Addr;
use agh_os::errno::{ErrnoText, PathError, SystemError};
use agh_os::fs::{Walk, walk_files};
use agh_os::log::{self, KEY_ERROR, Logger};
use agh_os::watcher::FsWatcher;
use parking_lot::RwLock;
use tokio::sync::watch;

/// The error if no file or directory of the paths exists.
pub const NO_HOSTS_PATHS: agh_base::Sentinel =
    agh_base::Sentinel::new("no valid paths to hosts files provided");

const PREFIX: &str = "hosts container";

struct State {
    logger: Logger,
    root: PathBuf,
    patterns: Vec<String>,
    /// `None` until the first load.
    current: RwLock<Option<Arc<DefaultStorage>>>,
}

/// `HostsContainer`.  Its updates are the latest storage, and they stop when
/// the container is closed or the watcher is shut down.
pub struct HostsContainer {
    state: Arc<State>,
    watcher: Arc<dyn FsWatcher>,
    updates: watch::Receiver<Arc<DefaultStorage>>,
    stop: watch::Sender<bool>,
}

impl HostsContainer {
    /// Reads the files of `paths`, relative to `root`, and watches them.  It
    /// must be called within a `tokio` runtime.
    pub fn new(
        logger: Logger,
        root: &Path,
        watcher: Arc<dyn FsWatcher>,
        paths: &[&str],
    ) -> Result<Self, Error> {
        Self::open(logger, root, watcher, paths).map_err(|e| e.context(PREFIX))
    }

    fn open(
        logger: Logger,
        root: &Path,
        watcher: Arc<dyn FsWatcher>,
        paths: &[&str],
    ) -> Result<Self, Error> {
        if paths.is_empty() {
            return Err(NO_HOSTS_PATHS.into());
        }
        let patterns = paths_to_patterns(root, paths)?;
        if patterns.is_empty() {
            return Err(NO_HOSTS_PATHS.into());
        }

        let state = Arc::new(State {
            logger,
            root: root.to_path_buf(),
            patterns,
            current: RwLock::default(),
        });
        log::debug!(state.logger, "starting");

        let (tx, updates) = watch::channel(Arc::default());
        // The first load is always an update, also without records.
        state.refresh(&tx)?;

        for p in paths {
            let p = root.join(p);
            if let Err(err) = watcher.add(&p) {
                if !is_not_exist(&err) {
                    return Err(err.context("adding path"));
                }
                log::debug!(
                    state.logger,
                    "expected path does not exist",
                    "path" => %p.display(),
                    KEY_ERROR => %err,
                );
            }
        }

        let (stop, mut stopped) = watch::channel(false);
        if let Some(mut events) = watcher.events() {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        event = events.recv() => {
                            if event.is_none() {
                                log::debug!(state.logger, "watcher closed the events channel");

                                break;
                            }
                            if let Err(err) = state.refresh(&tx) {
                                log::error!(state.logger, "refreshing", KEY_ERROR => %err);
                            }
                        }
                        _ = stopped.changed() => break,
                    }
                }
            });
        }

        Ok(Self {
            state,
            watcher,
            updates,
            stop,
        })
    }

    /// Stops watching.
    pub fn close(&self) {
        log::debug!(self.state.logger, "closing");
        self.watcher.shutdown();
        let _ = self.stop.send(true);
    }

    /// The channel of new storages.
    pub fn updates(&self) -> watch::Receiver<Arc<DefaultStorage>> {
        self.updates.clone()
    }

    /// The latest storage.
    pub fn storage(&self) -> Arc<DefaultStorage> {
        self.state.current.read().clone().unwrap_or_default()
    }

    /// The names of an address.
    pub fn by_addr(&self, addr: Addr) -> Vec<String> {
        use agh_base::hostsfile::Storage as _;

        self.storage().by_addr(addr).to_vec()
    }

    /// The addresses of a name.
    pub fn by_name(&self, name: &str) -> Vec<Addr> {
        use agh_base::hostsfile::Storage as _;

        self.storage().by_name(name).to_vec()
    }
}

impl State {
    fn refresh(&self, tx: &watch::Sender<Arc<DefaultStorage>>) -> Result<(), Error> {
        log::debug!(self.logger, "refreshing");

        let mut storage = DefaultStorage::new();
        let patterns: Vec<&str> = self.patterns.iter().map(String::as_str).collect();
        walk_files(&self.root, &patterns, |r| {
            parse(&mut storage, r)?;

            Ok(Walk::Continue(Vec::new()))
        })?;

        let storage = Arc::new(storage);
        if self.current.read().as_deref() != Some(&*storage) {
            *self.current.write() = Some(Arc::clone(&storage));
            log::debug!(self.logger, "sending update");
            tx.send_replace(storage);
        }

        Ok(())
    }
}

fn is_not_exist(err: &Error) -> bool {
    let kind = err
        .find::<PathError>()
        .map(|e| e.err.kind())
        .or_else(|| err.find::<SystemError>().map(|e| e.0.kind()));

    kind == Some(io::ErrorKind::NotFound)
}

/// The patterns for [`walk_files`]: files as they are, and all files of a
/// directory.  Missing paths are left out.
fn paths_to_patterns(root: &Path, paths: &[&str]) -> Result<Vec<String>, Error> {
    let mut patterns = Vec::new();
    for (i, p) in paths.iter().enumerate() {
        match std::fs::metadata(root.join(p)) {
            Ok(meta) if meta.is_dir() => patterns.push(format!("{}/*", p.trim_end_matches('/'))),
            Ok(_) => patterns.push((*p).to_owned()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(Error::msg(format!(
                    "path at index {i}: stat {p}: {}",
                    ErrnoText(&err)
                )));
            }
        }
    }

    Ok(patterns)
}
