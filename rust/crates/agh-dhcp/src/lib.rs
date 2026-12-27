//! DHCP lease storage and protocol support for AdGuard Home.

mod config;
mod database;
mod lease_table;
mod legacy_v4;
mod legacy_v6;

use std::fmt;
use std::io;
use std::net::IpAddr;

use agh_json::Time;

pub use config::{V4ServerConf, validate_legacy_v4};
pub use database::LeaseDb;
pub use legacy_v4::{LegacyV4Config, LegacyV4Server};
pub use legacy_v6::{LegacyV6Config, LegacyV6Server};

/// A lease persisted by AdGuard Home's legacy DHCP server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    /// Address assigned to the client.
    pub ip: IpAddr,
    /// Expiration time. Static leases do not write this field.
    pub expiry: Time,
    /// Client host name.
    pub hostname: String,
    /// Client hardware address.
    pub mac: Vec<u8>,
    /// Whether this lease was configured by an administrator.
    pub is_static: bool,
}

/// Why a lease database operation failed.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Json(serde_json::Error),
    AdGuard(agh_base::Error),
    Validation(String),
    InvalidDatabase(&'static str),
    InvalidPacket(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(f),
            Self::Json(err) => err.fmt(f),
            Self::AdGuard(err) => err.fmt(f),
            Self::Validation(err) => f.write_str(err),
            Self::InvalidDatabase(reason) => write!(f, "invalid DHCP lease database: {reason}"),
            Self::InvalidPacket(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for Error {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

impl From<agh_base::Error> for Error {
    fn from(err: agh_base::Error) -> Self {
        Self::AdGuard(err)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
