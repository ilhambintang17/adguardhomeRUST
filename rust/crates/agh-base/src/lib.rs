//! Go-compatible text, number, network, and container primitives.
//!
//! Everything that ends in a message or in a stored file has the exact text of
//! the Go original: the standard library of Go 1.27 and
//! `github.com/AdguardTeam/golibs`.
//!
//! Go strings may hold bytes that are not UTF-8.  Functions that parse or check
//! text take `impl AsRef<[u8]>`, so both `&str` and `&[u8]` work, and results
//! that may hold such bytes are [`ByteString`]s.

pub mod bytestring;
pub mod container;
pub mod duration;
pub mod error;
pub mod hostsfile;
pub mod idna;
pub mod lower;
pub mod mathutil;
pub mod netip;
pub mod netutil;
pub mod quote;
pub mod strconv;
pub mod stringutil;
mod tables;
pub mod url;
pub mod validate;

pub use bytestring::ByteString;
pub use error::{Error, ResultExt, Sentinel};
