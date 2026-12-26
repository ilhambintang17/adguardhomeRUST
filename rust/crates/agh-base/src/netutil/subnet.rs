//! Sets of networks.

use crate::netip::{Addr, Prefix};

/// A set of networks.  Functions are sets too, for example
/// [`is_locally_served`].
pub trait SubnetSet: Send + Sync {
    /// Returns true if a network of the set has the address.
    fn contains(&self, addr: Addr) -> bool;
}

impl SubnetSet for Prefix {
    fn contains(&self, addr: Addr) -> bool {
        Self::contains(*self, addr)
    }
}

impl SubnetSet for Vec<Prefix> {
    fn contains(&self, addr: Addr) -> bool {
        self.iter().any(|p| p.contains(addr.clone()))
    }
}

impl<F: Fn(Addr) -> bool + Send + Sync> SubnetSet for F {
    fn contains(&self, addr: Addr) -> bool {
        self(addr)
    }
}

/// Returns true if the address is in a network of [RFC 6303]:
///
/// - `10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`,
///   `192.0.2.0/24`, `192.168.0.0/16`, `198.51.100.0/24`, `203.0.113.0/24`,
///   `255.255.255.255/32`;
/// - `::/128`, `::1/128`, `2001:db8::/32`, `fd00::/8`, `fe80::/10`.
///
/// [RFC 6303]: https://datatracker.ietf.org/doc/html/rfc6303
pub fn is_locally_served(addr: Addr) -> bool {
    match addr.as_4().filter(|_| addr.is_4()) {
        Some(ip) => is_locally_served_v4(ip),
        None => addr.is_valid() && is_locally_served_v6(addr.as_16()),
    }
}

fn is_locally_served_v4(ip: [u8; 4]) -> bool {
    matches!(
        ip,
        [10 | 127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 168, ..]
            | [192, 0, 2, _]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
            | [255, 255, 255, 255]
    )
}

fn is_locally_served_v6(ip: [u8; 16]) -> bool {
    matches!(
        ip,
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 | 1]
            | [0x20, 0x01, 0x0d, 0xb8, ..]
            | [0xfe, 0x80..=0xbf, ..]
            | [0xfd, ..]
    )
}

/// Returns true if the address is in a network of the special-purpose address
/// registries of IANA:
///
/// - `0.0.0.0/8`, `100.64.0.0/10`, `192.0.0.0/24`, `192.88.99.0/24`,
///   `198.18.0.0/15`, `240.0.0.0/4`;
/// - `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `2001::/23`, `2002::/16`,
///   `2620:4f:8000::/48`, `fc00::/7`;
/// - all networks of [`is_locally_served`].
pub fn is_special_purpose(addr: Addr) -> bool {
    match addr.as_4().filter(|_| addr.is_4()) {
        Some(ip) => is_special_purpose_v4(ip) || is_locally_served_v4(ip),
        None => {
            let ip = addr.as_16();

            addr.is_valid() && (is_special_purpose_v6(ip) || is_locally_served_v6(ip))
        }
    }
}

fn is_special_purpose_v4(ip: [u8; 4]) -> bool {
    matches!(
        ip,
        [0 | 240.., ..]
            | [100, 64..=127, ..]
            | [192, 0, 0, _]
            | [192, 88, 99, _]
            | [198, 18 | 19, ..]
    )
}

fn is_special_purpose_v6(ip: [u8; 16]) -> bool {
    matches!(
        ip,
        [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, ..]
            | [0, 0x64, 0xff, 0x9b, 0, 1, ..]
            | [1, 0, 0, 0, 0, 0, 0, 0, ..]
            | [0x20, 0x01, 0 | 1, ..]
            | [0x20, 0x02, ..]
            | [0x26, 0x20, 0, 0x4f, 0x80, 0, ..]
            | [0xfc | 0xfd, ..]
    )
}
