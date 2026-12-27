//! DNSCrypt v2 resolver and client, with DNS stamps for upstream configuration.

mod certificate;
mod client;
mod framing;
mod packet;
mod server;
mod stamp;
mod udp;

pub use agh_base::Error;
pub use certificate::{Certificate, Construction, ResolverConfig, hex_decode_key, hex_encode_key};
pub use client::Client;
pub use server::{Resolver, RunningServer};
pub use stamp::{Stamp, StampProtocol};

/// Transport for a DNSCrypt session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}
