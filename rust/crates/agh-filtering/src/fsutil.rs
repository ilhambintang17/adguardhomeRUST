//! File errors with the Go texts.

use std::fs::File;
use std::path::Path;

use agh_os::errno::PathError;

/// `os.Open`.
pub(crate) fn open(path: &Path) -> Result<File, agh_base::Error> {
    File::open(path).map_err(|err| PathError::new("open", path, err).into())
}
