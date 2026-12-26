//! The files that AdGuard Home keeps with `go.etcd.io/bbolt` (`stats.db` and
//! `sessions.db`), in the same format, so that either version can read what the
//! other one wrote.
//!
//! Only what AdGuard Home does is here: one writer, buckets in the root, and
//! whole values.  Buckets inside buckets are read and kept, but cannot be
//! changed.  [`UnitDb`] is the `encoding/gob` value of `stats.db`.

mod db;
mod disk;
mod gob;
mod page;

#[cfg(test)]
extern crate self as agh_bbolt;
#[cfg(test)]
mod faults;

use std::fmt;
use std::io;

pub use db::{Db, Entry, Tx};
pub use gob::{CountPair, DecodeError, UnitDb};

/// Why a database operation failed.  The text is that of `bbolt/errors`.
#[derive(Debug)]
pub enum Error {
    Invalid,
    VersionMismatch,
    Checksum,
    Timeout,
    BucketNotFound,
    BucketNameRequired,
    KeyRequired,
    KeyTooLarge,
    ValueTooLarge,
    IncompatibleValue,
    /// The pages do not form a database.  Go would panic here.
    Corrupt(&'static str),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid database",
            Self::VersionMismatch => "version mismatch",
            Self::Checksum => "checksum error",
            Self::Timeout => "timeout",
            Self::BucketNotFound => "bucket not found",
            Self::BucketNameRequired => "bucket name required",
            Self::KeyRequired => "key required",
            Self::KeyTooLarge => "key too large",
            Self::ValueTooLarge => "value too large",
            Self::IncompatibleValue => "incompatible value",
            Self::Corrupt(what) => return write!(f, "corrupt database: {what}"),
            Self::Io(e) => return e.fmt(f),
        })
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The result of a database operation.
pub type Result<T> = std::result::Result<T, Error>;
