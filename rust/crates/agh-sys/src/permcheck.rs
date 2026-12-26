//! Checks and fixes the permissions of the files and directories of AdGuard
//! Home.  Everything is only logged; no function fails.

use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use agh_base::Error;
use agh_os::errno::PathError;
use agh_os::fs::{PERM_DIR, PERM_FILE};
use agh_os::log::{self, KEY_ERROR, Logger, Value};

/// The paths that are checked.
#[derive(Clone, Copy, Debug)]
pub struct Paths<'a> {
    /// The working directory.
    pub work_dir: &'a Path,
    /// The data directory.
    pub data_dir: &'a Path,
    /// The directory of the statistics.
    pub stats_dir: &'a Path,
    /// The directory of the query log.
    pub querylog_dir: &'a Path,
    /// The configuration file.
    pub conf_path: &'a Path,
}

/// Logs what has unexpected permissions.
pub fn check(l: &Logger, paths: Paths<'_>) {
    let dirs = l.with(&[("type", Value::Str("directory"))]);
    let files = l.with(&[("type", Value::Str("file"))]);
    for (path, is_dir) in entities(paths) {
        if is_dir {
            check_path(&dirs, &path, PERM_DIR);
        } else {
            check_path(&files, &path, PERM_FILE);
        }
    }
}

/// Reports whether the permissions have to be changed, judging by the
/// configuration file.
pub fn needs_migration(l: &Logger, conf_path: &Path) -> bool {
    match stat(conf_path) {
        Ok(mode) => mode != PERM_FILE,
        // Likely the first run.
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            let err = Error::from(PathError::new("stat", conf_path, err));
            log::error!(l, "checking a need for permission migration", KEY_ERROR => %err);

            true
        }
    }
}

/// Changes the permissions of the files and directories.
pub fn migrate(l: &Logger, paths: Paths<'_>) {
    let dirs = l.with(&[("type", Value::Str("directory"))]);
    let files = l.with(&[("type", Value::Str("file"))]);
    for (path, is_dir) in entities(paths) {
        if is_dir {
            chmod_path(&dirs, &path, PERM_DIR);
        } else {
            chmod_path(&files, &path, PERM_FILE);
        }
    }
}

/// The paths to check and whether each is a directory, in the order of the
/// checks.
fn entities(p: Paths<'_>) -> Vec<(PathBuf, bool)> {
    let data_file = |dir: &Path, name: &str| (join(dir, name), false);
    let mut res = vec![
        (p.work_dir.to_owned(), true),
        (p.conf_path.to_owned(), false),
        (p.data_dir.to_owned(), true),
        (join(p.data_dir, "filters"), true),
        data_file(p.data_dir, "sessions.db"),
        data_file(p.data_dir, "leases.json"),
    ];

    // Go compares the texts, not the paths.
    if p.data_dir.as_os_str() != p.querylog_dir.as_os_str() {
        res.push((p.querylog_dir.to_owned(), true));
    }
    res.push(data_file(p.querylog_dir, "querylog.json"));
    res.push(data_file(p.querylog_dir, "querylog.json.1"));

    if p.data_dir.as_os_str() != p.stats_dir.as_os_str() {
        res.push((p.stats_dir.to_owned(), true));
    }
    res.push(data_file(p.stats_dir, "stats.db"));

    res
}

/// Go's `filepath.Join` for a directory and a plain file name.
fn join(dir: &Path, name: &str) -> PathBuf {
    let dir = dir.as_os_str().as_bytes();
    if dir.is_empty() {
        return PathBuf::from(name);
    }

    let rooted = dir[0] == b'/';
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in dir.split(|&b| b == b'/').chain([name.as_bytes()]) {
        match part {
            b"" | b"." => {}
            b".." if parts.last().is_some_and(|&p| p != b"..") => {
                parts.pop();
            }
            b".." if rooted => {}
            _ => parts.push(part),
        }
    }

    let mut res = if rooted { vec![b'/'] } else { Vec::new() };
    res.extend_from_slice(&parts.join(&b'/'));

    PathBuf::from(OsString::from_vec(res))
}

/// Returns the permission bits of the file.
fn stat(path: &Path) -> io::Result<u32> {
    // The standard library reports a NUL byte without the number of the error
    // that Go has.
    if path.as_os_str().as_bytes().contains(&0) {
        return Err(io::Error::from_raw_os_error(nix::libc::EINVAL));
    }

    fs::metadata(path).map(|m| m.permissions().mode() & 0o777)
}

/// Writes permissions like Go's `%#o`.
fn octal(mode: u32) -> String {
    if mode == 0 {
        "0".to_owned()
    } else {
        format!("0{mode:o}")
    }
}

fn check_path(l: &Logger, path: &Path, want: u32) {
    let l = l.with(&[("path", Value::ByteStr(path.as_os_str().as_bytes()))]);
    match stat(path) {
        Ok(perm) if perm == want => {}
        Ok(perm) => {
            log::warn!(
                l,
                "found unexpected permissions",
                "perm" => octal(perm).as_str(),
                "want" => octal(want).as_str(),
            );
        }
        Err(err) => {
            let missing = err.kind() == io::ErrorKind::NotFound;
            let err = Error::from(PathError::new("stat", path, err));
            if missing {
                log::debug!(l, "checking permissions", KEY_ERROR => %err);
            } else {
                log::error!(l, "checking permissions", KEY_ERROR => %err);
            }
        }
    }
}

fn chmod_path(l: &Logger, path: &Path, mode: u32) {
    let path_attr = ("path", Value::ByteStr(path.as_os_str().as_bytes()));
    let res = if path.as_os_str().as_bytes().contains(&0) {
        Err(io::Error::from_raw_os_error(nix::libc::EINVAL))
    } else {
        fs::set_permissions(path, Permissions::from_mode(mode))
    };

    let Err(err) = res else {
        l.log(log::Level::Info, "changed permissions", &[path_attr]);

        return;
    };

    let missing = err.kind() == io::ErrorKind::NotFound;
    let err = Error::from(PathError::new("chmod", path, err));
    let err_attr = (KEY_ERROR, Value::Display(&err));
    if missing {
        l.log(
            log::Level::Debug,
            "checking permissions",
            &[path_attr, err_attr],
        );
    } else {
        let target = octal(mode);
        l.log(
            log::Level::Error,
            "cannot change permissions; this can leave your system vulnerable, see \
             https://adguard-dns.io/kb/adguard-home/running-securely/#os-service-concerns",
            &[path_attr, ("target_perm", Value::Str(&target)), err_attr],
        );
    }
}
