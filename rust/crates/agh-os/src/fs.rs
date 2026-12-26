//! Helpers for files.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use agh_base::quote::quote;
use agh_base::{Error, Sentinel};

use crate::errno::path_error;
use crate::glob::glob;

/// The default permissions of directories.
pub const PERM_DIR: u32 = 0o700;

/// The default permissions of executable files.
pub const PERM_EXE: u32 = 0o700;

/// The default permissions of other files.
pub const PERM_FILE: u32 = 0o600;

/// The root directory.
pub const ROOT_DIR: &str = "/";

/// Reads a file.  The error has the text of Go's `os.ReadFile`.
pub fn read_file(path: impl AsRef<Path>) -> Result<Vec<u8>, Error> {
    let path = path.as_ref();
    let mut file = File::open(path).map_err(path_error("open", path))?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(path_error("read", path))?;

    Ok(data)
}

/// Writes data to a file, creating or truncating it, like Go's `os.WriteFile`.
/// The permissions only matter for a new file.
///
/// A crash may leave the file incomplete.  To prevent that, use
/// [`renameio::write_file`](crate::renameio::write_file).
pub fn write_file(path: impl AsRef<Path>, data: &[u8], perm: u32) -> Result<(), Error> {
    let path = path.as_ref();
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(perm)
        .open(path)
        .map_err(path_error("open", path))?;

    file.write_all(data).map_err(path_error("write", path))
}

/// Returns the shortest path that means the same, `filepath.Clean`.
pub fn clean(path: &[u8]) -> Vec<u8> {
    let is_rooted = path.first() == Some(&b'/');
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in path.split(|&b| b == b'/') {
        match part {
            b"" | b"." => {}
            b".." if parts.last().is_some_and(|&p| p != b"..") => {
                parts.pop();
            }
            // Nothing is above the root.
            b".." if is_rooted => {}
            _ => parts.push(part),
        }
    }

    let mut res = if is_rooted { vec![b'/'] } else { Vec::new() };
    res.extend(parts.join(&b'/'));
    if res.is_empty() {
        res.push(b'.');
    }

    res
}

/// Returns all but the last element of the path, cleaned, `filepath.Dir`.
pub fn dir(path: &[u8]) -> Vec<u8> {
    let end = path.iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);

    clean(&path[..end])
}

/// What [`walk_files`] does after a file.
pub enum Walk {
    /// Go on, also with the files that match these patterns.
    Continue(Vec<String>),

    /// Stop, because the file has what was wanted.
    Stop,
}

/// Calls `visit` for the files that match the initial patterns and those that
/// `visit` returns, each file once.  The patterns are relative to `root`.
/// Directories and files that are gone are skipped.
///
/// Returns true if `visit` has stopped the walk.
pub fn walk_files(
    root: &Path,
    initial: &[&str],
    mut visit: impl FnMut(&mut dyn Read) -> Result<Walk, Error>,
) -> Result<bool, Error> {
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    add_matches(root, initial, &mut seen, &mut files)?;

    let mut i = 0;
    while let Some(name) = files.get(i) {
        let context = |err: Error| err.context(format_args!("checking {}", quote(name)));
        match visit_file(root, name, &mut visit).map_err(context)? {
            Walk::Stop => return Ok(true),
            Walk::Continue(patterns) => {
                let mut found = Vec::new();
                add_matches(root, &patterns, &mut seen, &mut found).map_err(context)?;
                files.append(&mut found);
            }
        }

        i += 1;
    }

    Ok(false)
}

fn visit_file(
    root: &Path,
    name: &str,
    visit: &mut impl FnMut(&mut dyn Read) -> Result<Walk, Error>,
) -> Result<Walk, Error> {
    let mut file = match File::open(root.join(name)) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(Walk::Continue(Vec::new()));
        }
        Err(err) => return Err(path_error("open", Path::new(name))(err)),
    };

    let meta = file
        .metadata()
        .map_err(path_error("stat", &root.join(name)))?;
    if meta.is_dir() {
        return Ok(Walk::Continue(Vec::new()));
    }

    visit(&mut file)
}

/// Adds the files that match the patterns and have not been seen yet.
fn add_matches(
    root: &Path,
    patterns: &[impl AsRef<str>],
    seen: &mut HashSet<String>,
    files: &mut Vec<String>,
) -> Result<(), Error> {
    for pattern in patterns {
        let pattern = pattern.as_ref();
        let matches = glob(root, pattern).map_err(|err: Sentinel| {
            Error::from(err).context(format_args!("invalid pattern {}", quote(pattern)))
        })?;

        files.extend(matches.into_iter().filter(|name| seen.insert(name.clone())));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `checkFile` of `internal/aghos`: a file that is gone and a directory are
    /// skipped, other errors of opening are returned.
    #[test]
    fn check_file() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut visit = |_: &mut dyn Read| Ok(Walk::Stop);

        for name in ["lol", "src"] {
            let res = visit_file(root, name, &mut visit);
            assert!(
                matches!(res, Ok(Walk::Continue(p)) if p.is_empty()),
                "{name}"
            );
        }

        let res = visit_file(root, "Cargo.toml/x", &mut visit);
        let err = res.err().map(|e| e.to_string());
        assert_eq!(err.as_deref(), Some("open Cargo.toml/x: not a directory"));
    }
}
