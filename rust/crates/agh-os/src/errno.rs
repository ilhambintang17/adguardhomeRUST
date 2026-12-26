//! Errors of system calls with the text of Go.
//!
//! Rust shows a missing file as `No such file or directory (os error 2)`, and Go
//! as `no such file or directory`.  These texts are in logs and API responses.

use std::error::Error as StdError;
use std::fmt::{self, Display};
use std::io;
use std::path::{Path, PathBuf};

use agh_base::Error;

/// Shows an I/O error with the text of Go.
pub struct ErrnoText<'a>(pub &'a io::Error);

impl Display for ErrnoText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(code) = self.0.raw_os_error() else {
            return self.0.fmt(f);
        };

        match usize::try_from(code).ok().and_then(|i| MESSAGES.get(i)) {
            Some(&"") | None => write!(f, "errno {code}"),
            Some(text) => f.write_str(text),
        }
    }
}

/// A failed system call, `syscall.Errno`.
#[derive(Debug)]
pub struct SystemError(pub io::Error);

impl Display for SystemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        ErrnoText(&self.0).fmt(f)
    }
}

impl StdError for SystemError {}

impl From<SystemError> for Error {
    fn from(e: SystemError) -> Self {
        Self::new(e)
    }
}

impl From<nix::errno::Errno> for SystemError {
    fn from(e: nix::errno::Errno) -> Self {
        Self(e.into())
    }
}

/// A failed operation on a file, `*fs.PathError`.
#[derive(Debug)]
pub struct PathError {
    /// The name of the operation, for example `open`.
    pub op: &'static str,

    /// The path to the file.
    pub path: PathBuf,

    /// The reason.
    pub err: io::Error,
}

impl PathError {
    /// Returns an error with the text `op path: reason`.
    pub fn new(op: &'static str, path: impl Into<PathBuf>, err: io::Error) -> Self {
        Self {
            op,
            path: path.into(),
            err,
        }
    }
}

impl Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}: {}",
            self.op,
            self.path.display(),
            ErrnoText(&self.err),
        )
    }
}

impl StdError for PathError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.err)
    }
}

impl From<PathError> for Error {
    fn from(e: PathError) -> Self {
        Self::new(e)
    }
}

/// Converts the error of an operation on a file.
pub(crate) fn path_error<'a>(
    op: &'static str,
    path: &'a Path,
) -> impl FnOnce(io::Error) -> Error + use<'a> {
    move |err| PathError::new(op, path, err).into()
}

/// Returns the kind of the I/O error in the chain of `err`, if there is one.
/// Use it where Go checks for `fs.ErrNotExist` and similar errors.
pub fn io_error_kind(err: &Error) -> Option<io::ErrorKind> {
    err.find::<PathError>()
        .map(|e| e.err.kind())
        .or_else(|| err.find::<SystemError>().map(|e| e.0.kind()))
}

/// The table from Go's `syscall` package for Linux.
static MESSAGES: [&str; 133] = [
    "",
    "operation not permitted",
    "no such file or directory",
    "no such process",
    "interrupted system call",
    "input/output error",
    "no such device or address",
    "argument list too long",
    "exec format error",
    "bad file descriptor",
    "no child processes",
    "resource temporarily unavailable",
    "cannot allocate memory",
    "permission denied",
    "bad address",
    "block device required",
    "device or resource busy",
    "file exists",
    "invalid cross-device link",
    "no such device",
    "not a directory",
    "is a directory",
    "invalid argument",
    "too many open files in system",
    "too many open files",
    "inappropriate ioctl for device",
    "text file busy",
    "file too large",
    "no space left on device",
    "illegal seek",
    "read-only file system",
    "too many links",
    "broken pipe",
    "numerical argument out of domain",
    "numerical result out of range",
    "resource deadlock avoided",
    "file name too long",
    "no locks available",
    "function not implemented",
    "directory not empty",
    "too many levels of symbolic links",
    "",
    "no message of desired type",
    "identifier removed",
    "channel number out of range",
    "level 2 not synchronized",
    "level 3 halted",
    "level 3 reset",
    "link number out of range",
    "protocol driver not attached",
    "no CSI structure available",
    "level 2 halted",
    "invalid exchange",
    "invalid request descriptor",
    "exchange full",
    "no anode",
    "invalid request code",
    "invalid slot",
    "",
    "bad font file format",
    "device not a stream",
    "no data available",
    "timer expired",
    "out of streams resources",
    "machine is not on the network",
    "package not installed",
    "object is remote",
    "link has been severed",
    "advertise error",
    "srmount error",
    "communication error on send",
    "protocol error",
    "multihop attempted",
    "RFS specific error",
    "bad message",
    "value too large for defined data type",
    "name not unique on network",
    "file descriptor in bad state",
    "remote address changed",
    "can not access a needed shared library",
    "accessing a corrupted shared library",
    ".lib section in a.out corrupted",
    "attempting to link in too many shared libraries",
    "cannot exec a shared library directly",
    "invalid or incomplete multibyte or wide character",
    "interrupted system call should be restarted",
    "streams pipe error",
    "too many users",
    "socket operation on non-socket",
    "destination address required",
    "message too long",
    "protocol wrong type for socket",
    "protocol not available",
    "protocol not supported",
    "socket type not supported",
    "operation not supported",
    "protocol family not supported",
    "address family not supported by protocol",
    "address already in use",
    "cannot assign requested address",
    "network is down",
    "network is unreachable",
    "network dropped connection on reset",
    "software caused connection abort",
    "connection reset by peer",
    "no buffer space available",
    "transport endpoint is already connected",
    "transport endpoint is not connected",
    "cannot send after transport endpoint shutdown",
    "too many references: cannot splice",
    "connection timed out",
    "connection refused",
    "host is down",
    "no route to host",
    "operation already in progress",
    "operation now in progress",
    "stale file handle",
    "structure needs cleaning",
    "not a XENIX named type file",
    "no XENIX semaphores available",
    "is a named type file",
    "remote I/O error",
    "disk quota exceeded",
    "no medium found",
    "wrong medium type",
    "operation canceled",
    "required key not available",
    "key has expired",
    "key has been revoked",
    "key was rejected by service",
    "owner died",
    "state not recoverable",
    "operation not possible due to RF-kill",
];
