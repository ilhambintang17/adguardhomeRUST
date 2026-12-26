//! Files that replace others atomically, a port of `google/renameio`.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::hash::{BuildHasher as _, RandomState};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use agh_base::Error;
use agh_base::error::with_deferred;

use crate::errno::{PathError, path_error};

/// How often to try another name for a temporary file.
const MAX_ATTEMPTS: usize = 10_000;

/// The bits of the mode that are permissions.
const PERM_MASK: u32 = 0o777;

/// A temporary file that is going to replace another one.  If it is dropped
/// before that, it is deleted, and the other file stays as it was.
#[derive(Debug)]
pub struct PendingFile {
    file: File,
    temp_path: PathBuf,
    path: PathBuf,

    /// Whether there is no temporary file any more.
    is_done: bool,
}

impl PendingFile {
    /// Creates a temporary file for the given path.  `perm` are the permissions
    /// of the new file, from which the umask is subtracted.
    pub fn new(path: impl Into<PathBuf>, perm: u32) -> Result<Self, Error> {
        let path = path.into();
        let (file, temp_path) = create_temp(&temp_dir(&path), &path, perm & PERM_MASK)?;

        Ok(Self {
            file,
            temp_path,
            path,
            is_done: false,
        })
    }

    /// Deletes the temporary file without replacing anything.
    pub fn cleanup(mut self) -> Result<(), Error> {
        self.is_done = true;

        fs::remove_file(&self.temp_path).map_err(path_error("remove", &self.temp_path))
    }

    /// Writes the data to the disk and replaces the other file.
    pub fn close_replace(mut self) -> Result<(), Error> {
        self.file
            .sync_all()
            .map_err(path_error("sync", &self.temp_path))?;

        let rename_err = |err| {
            let mut paths = self.temp_path.clone().into_os_string();
            paths.push(" ");
            paths.push(&self.path);

            PathError::new("rename", paths, err)
        };

        // Go's os.Rename checks Lstat(newname) and returns EEXIST when the
        // destination is an existing directory, whereas Linux rename(2) returns
        // EISDIR.
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.is_dir()
        {
            match fs::symlink_metadata(&self.temp_path) {
                Err(err) => return Err(rename_err(err).into()),
                Ok(old_meta)
                    if self.path == self.temp_path
                        || (meta.dev(), meta.ino()) != (old_meta.dev(), old_meta.ino()) =>
                {
                    return Err(rename_err(nix::errno::Errno::EEXIST.into()).into());
                }
                Ok(_) => {}
            }
        }

        fs::rename(&self.temp_path, &self.path).map_err(rename_err)?;
        self.is_done = true;

        Ok(())
    }

    /// Finishes the work with the file after a function that wrote to it: deletes
    /// the file if the function has failed, and replaces the other one if not.
    pub fn finish<T>(self, returned: Result<T, Error>) -> Result<T, Error> {
        let deferred = if returned.is_err() {
            self.cleanup()
        } else {
            self.close_replace()
        };

        with_deferred(returned, deferred)
    }
}

impl Write for PendingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Drop for PendingFile {
    fn drop(&mut self) {
        if !self.is_done {
            // There is nobody to report the error to.
            let _ = fs::remove_file(&self.temp_path);
        }
    }
}

/// Replaces the contents of a file atomically, `maybe.WriteFile`.  An existing
/// file keeps its permissions, and a new one gets `perm` without the umask.
pub fn write_file(path: impl AsRef<Path>, data: &[u8], perm: u32) -> Result<(), Error> {
    let path = path.as_ref();
    let existing = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Some(meta.mode() & PERM_MASK),
        Ok(_) => None,
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(path_error("lstat", path)(err)),
    };

    let mut pending = PendingFile::new(path, existing.unwrap_or(perm))?;
    if let Some(perm) = existing {
        pending
            .file
            .set_permissions(Permissions::from_mode(perm))
            .map_err(path_error("chmod", &pending.temp_path))?;
    }

    pending
        .file
        .write_all(data)
        .map_err(path_error("write", &pending.temp_path))?;

    pending.close_replace()
}

/// Returns the system directory for temporary files if a file can be renamed
/// from there to `path`, or else the directory of `path`.
fn temp_dir(path: &Path) -> PathBuf {
    let fallback = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let system = or_tmp(std::env::temp_dir());

    let Ok((_, src)) = create_temp(&system, path, 0o600) else {
        return fallback.to_owned();
    };

    let can_rename = match create_temp(fallback, path, 0o600) {
        Ok((_, dst)) => {
            let res = fs::rename(&src, &dst);
            let _ = fs::remove_file(&dst);

            res.is_ok()
        }
        Err(_) => false,
    };

    if can_rename {
        system
    } else {
        let _ = fs::remove_file(&src);

        fallback.to_owned()
    }
}

/// Returns `/tmp` for an empty directory, which is what an empty `TMPDIR` gives.
fn or_tmp(dir: PathBuf) -> PathBuf {
    if dir.as_os_str().is_empty() {
        PathBuf::from("/tmp")
    } else {
        dir
    }
}

/// Creates a hidden file with a random name that is similar to that of `path`.
fn create_temp(dir: &Path, path: &Path, perm: u32) -> Result<(File, PathBuf), Error> {
    let mut prefix = OsString::from(".");
    prefix.push(path.file_name().unwrap_or_default());

    let mut attempt = 0;
    loop {
        let mut name = prefix.clone();
        name.push((RandomState::new().hash_one(attempt) >> 1).to_string());
        let temp_path = dir.join(name);

        let res = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(perm)
            .open(&temp_path);

        attempt += 1;
        match res {
            Ok(file) => return Ok((file, temp_path)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && attempt <= MAX_ATTEMPTS => {}
            Err(err) => return Err(PathError::new("open", temp_path, err).into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `os.TempDir` of Go doesn't take an empty `TMPDIR` as a directory.
    #[test]
    fn empty_tmpdir() {
        assert_eq!(or_tmp(PathBuf::new()), Path::new("/tmp"));
        assert_eq!(or_tmp(PathBuf::from("/var/tmp")), Path::new("/var/tmp"));
    }
}
