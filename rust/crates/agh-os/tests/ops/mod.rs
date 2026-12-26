//! The operations that both sides implement.

mod arp;
mod cache;
mod files;
mod log;
mod rdns;
mod text;

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::common::{Args, Op, Outcome, Rng};

/// Returns all operations.
pub fn all() -> Vec<Op> {
    [
        arp::ops(),
        cache::ops(),
        files::ops(),
        log::ops(),
        rdns::ops(),
        text::ops(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn ok(s: impl Into<Vec<u8>>) -> Outcome {
    Ok(s.into())
}

fn text(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap()
}

fn int(b: &[u8]) -> i64 {
    text(b).parse().unwrap()
}

/// Shows an error like `%v` does.
fn show_result<T>(res: Result<T, impl std::fmt::Display>) -> String {
    res.map_or_else(|err| err.to_string(), |_| "<nil>".to_owned())
}

/// No random inputs, only fixed cases.
fn fixed_only(_: &mut Rng) -> Option<Args> {
    None
}

/// A new temporary directory that is deleted at the end.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        Self::in_dir(std::env::temp_dir())
    }

    /// A directory for sockets, whose paths have a small limit.
    fn short() -> Self {
        Self::in_dir(PathBuf::from("/tmp"))
    }

    fn in_dir(parent: PathBuf) -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);

        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!("agh-os-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        Self(dir)
    }

    /// Replaces the name of the directory, which is different in the oracle.
    fn hide(&self, s: &str) -> String {
        s.replace(self.0.to_str().unwrap(), "DIR")
    }

    /// Writes files.  `files` are pairs of a path and the contents.  A path with
    /// a slash at the end is a directory.
    fn write_tree(&self, files: &[Vec<u8>]) {
        for file in files.chunks_exact(2) {
            let name = text(&file[0]);
            let path = self.0.join(name);
            if name.ends_with('/') {
                std::fs::create_dir_all(path).unwrap();

                continue;
            }

            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            // The name may be that of a directory.  The oracle ignores it too.
            let _ = std::fs::write(path, &file[1]);
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
