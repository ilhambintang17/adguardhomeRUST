//! DHCP lease storage and protocol support for AdGuard Home.

mod config;
mod database;
mod host;
mod hostname;
mod http;
#[cfg(target_os = "linux")]
mod linux;
mod server;
mod v4;
mod v6;
mod wire;

use std::fmt;
use std::io;
use std::net::IpAddr;

use agh_json::Time;

pub use config::{V4ServerConf, validate_legacy_v4};
pub use database::LeaseDb;
pub use host::{Host, Iface, RaParams, Running, StaticIpError};
pub use http::HttpResponse;
#[cfg(target_os = "linux")]
pub use linux::{LinuxHost, SystemNet};
pub use server::{Dhcp, DhcpSettings, V4Settings, V6Settings};
pub use v4::{ConflictProbe, Destination, LegacyV4Config, LegacyV4Server};
pub use v6::{LegacyV6Config, LegacyV6Server};

/// What the server tells its listeners, the `LeaseChanged*` constants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notify {
    Added = 0,
    AddedStatic = 1,
    RemovedStatic = 2,
    RemovedAll = 3,
    /// The leases must be persisted.
    Store = 4,
}

/// A lease persisted by AdGuard Home's legacy DHCP server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lease {
    /// Address assigned to the client.
    pub ip: IpAddr,
    /// The IPv6 zone of the address, usually empty. Go keeps it in static
    /// leases, and a zoned address differs from the plain one.
    pub zone: String,
    /// Expiration time. Static leases do not write this field.
    pub expiry: Time,
    /// Client host name.
    pub hostname: String,
    /// Client hardware address.
    pub mac: Vec<u8>,
    /// Whether this lease was configured by an administrator.
    pub is_static: bool,
}

impl Lease {
    /// The address with its zone, as `netip.Addr.String`.
    pub fn address(&self) -> String {
        if self.zone.is_empty() {
            self.ip.to_string()
        } else {
            format!("{}%{}", self.ip, self.zone)
        }
    }

    /// `netip.Addr` equality, which includes the zone.
    pub(crate) fn same_address(&self, other: &Lease) -> bool {
        self.ip == other.ip && self.zone == other.zone
    }
}

/// Why a lease database operation failed.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    AdGuard(agh_base::Error),
    Validation(String),
    InvalidDatabase(&'static str),
    InvalidPacket(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(f),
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

impl From<agh_base::Error> for Error {
    fn from(err: agh_base::Error) -> Self {
        Self::AdGuard(err)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub use wire::{Write, v4_writes};
