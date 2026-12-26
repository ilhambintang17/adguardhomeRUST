use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;

use agh_os::exec::{CommandRunner, SystemRunner};

/// What the service manager sees of the system.  Tests give it other files and
/// commands.
#[derive(Clone)]
pub struct Host {
    /// The directory that holds the files of the system, normally `/`.
    pub root: PathBuf,

    /// The directories of the programs, like `PATH`.
    pub search_path: OsString,

    /// Runs the commands.
    pub runner: Arc<dyn CommandRunner>,
}

impl Host {
    /// The machine that the program runs on.
    pub fn system() -> Self {
        Self {
            root: PathBuf::from("/"),
            search_path: std::env::var_os("PATH").unwrap_or_default(),
            runner: Arc::new(SystemRunner),
        }
    }

    /// Where the file with the absolute path `path` is.
    pub(super) fn file(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    pub(super) fn exists(&self, path: &str) -> bool {
        self.file(path).metadata().is_ok()
    }

    /// Reports whether `exec.LookPath` would find the program.
    pub(super) fn has_program(&self, name: &str) -> bool {
        use std::os::unix::fs::PermissionsExt as _;

        std::env::split_paths(&self.search_path)
            .map(|dir| dir.join(name))
            .find(|path| {
                path.metadata()
                    .is_ok_and(|m| !m.is_dir() && m.permissions().mode() & 0o111 != 0)
            })
            // Go refuses a program that is found relative to the current
            // directory.
            .is_some_and(|path| path.is_absolute())
    }
}
