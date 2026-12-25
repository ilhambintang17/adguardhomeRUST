//! Names of addresses in the domains `in-addr.arpa` and `ip6.arpa`.

use std::fmt::Write as _;

use super::mac::hex_digit;
use super::{bad, check_name, is_uint, too_long};
use crate::error::{Error, Sentinel};
use crate::lower::to_lower_bytes;
use crate::netip::{Addr, Prefix};
use crate::quote::{quote, quote_rune};
use crate::strconv;

/// The name is not a full reversed address.
pub const ERR_NOT_A_REVERSED_IP: Sentinel = Sentinel::new("not a full reversed ip address");

/// The name is not a reversed address or network.
pub const ERR_NOT_A_REVERSED_SUBNET: Sentinel = Sentinel::new("not a reversed ip network");

const KIND: &str = "arpa domain name";

const V4_DOMAIN: &[u8] = b"in-addr.arpa";
const V6_DOMAIN: &[u8] = b"ip6.arpa";

/// The length of the name of an IPv6 address: 32 digits with dots and the
/// domain.
const V6_LEN: usize = 32 * 2 + V6_DOMAIN.len();

/// Returns the address with the name, which may end with a dot,
/// `netutil.IPFromReversedAddr`.
pub fn ip_from_reversed_addr(arpa: impl AsRef<[u8]>) -> Result<Addr, Error> {
    with_valid_name(arpa.as_ref(), |arpa| {
        if let Some(ip) = arpa.strip_suffix(b".in-addr.arpa") {
            v4_addr(ip)
        } else if !arpa.ends_with(b".ip6.arpa") {
            Err(ERR_NOT_A_REVERSED_IP.into())
        } else if arpa.len() == V6_LEN {
            v6_addr(arpa)
        } else {
            Err(Error::msg(format!(
                "bad {KIND} length {}, allowed: {V6_LEN}",
                arpa.len()
            )))
        }
    })
}

/// Checks the name and calls `f` with it in lower case.
fn with_valid_name<T>(name: &[u8], f: impl FnOnce(&[u8]) -> Result<T, Error>) -> Result<T, Error> {
    let name = name.strip_suffix(b".").unwrap_or(name);

    check_name(name, "domain name", super::LABEL_DOMAIN)
        .and_then(|()| f(&to_lower_bytes(name)))
        .map_err(|e| bad(KIND, name, e))
}

/// Returns the name of an address, `netutil.IPToReversedAddr`.
pub fn ip_to_reversed_addr(addr: Addr) -> Result<String, Error> {
    if !addr.is_valid() {
        return Err(Error::msg(r#"bad ip address "<nil>""#));
    }

    let mut s = String::with_capacity(V6_LEN);
    // Writing to a string cannot fail.
    if let Some([a, b, c, d]) = addr.unmap().as_4() {
        let _ = write!(s, "{d}.{c}.{b}.{a}.in-addr.arpa");
    } else {
        for b in addr.as_16().iter().rev() {
            let _ = write!(s, "{:x}.{:x}.", b & 0xf, b >> 4);
        }
        s.push_str("ip6.arpa");
    }

    Ok(s)
}

fn v4_addr(ip: &[u8]) -> Result<Addr, Error> {
    let addr = Addr::parse(ip)?;
    let [a, b, c, d] = addr
        .as_4()
        .filter(|_| addr.is_4())
        .ok_or_else(|| Error::msg(format!("bad ipv4 address {}", quote(ip))))?;

    Ok(Addr::from_4([d, c, b, a]))
}

fn bad_rune(b: u8) -> Error {
    Error::msg(format!("bad {KIND} rune {}", quote_rune(char::from(b))))
}

fn nibble(b: u8) -> Result<u8, Error> {
    hex_digit(b).ok_or_else(|| bad_rune(b))
}

/// Parses a name of [`V6_LEN`] bytes.
fn v6_addr(arpa: &[u8]) -> Result<Addr, Error> {
    let mut ip = [0; 16];
    for (b, group) in ip.iter_mut().rev().zip(arpa.chunks_exact(4)) {
        let &[lo, dot_lo, hi, dot_hi] = group else {
            unreachable!("the chunks have four bytes");
        };
        *b = nibble(lo)? | nibble(hi)? << 4;
        if [dot_lo, dot_hi] != *b".." {
            return Err(ERR_NOT_A_REVERSED_IP.into());
        }
    }

    Ok(Addr::from_16(ip))
}

/// Returns the network with the name, which may be the name of an address,
/// `netutil.PrefixFromReversedAddr`.  The domains themselves are the networks of
/// all addresses.
pub fn prefix_from_reversed_addr(arpa: impl AsRef<[u8]>) -> Result<Prefix, Error> {
    with_valid_name(arpa.as_ref(), |arpa| {
        if arpa.ends_with(V4_DOMAIN) {
            v4_prefix(arpa)
        } else if arpa.ends_with(V6_DOMAIN) {
            v6_prefix(arpa)
        } else {
            Err(ERR_NOT_A_REVERSED_SUBNET.into())
        }
    })
}

/// Returns the network in the last labels of a domain, if any,
/// `netutil.ExtractReversedAddr`.
pub fn extract_reversed_addr(domain: impl AsRef<[u8]>) -> Result<Prefix, Error> {
    with_valid_name(domain.as_ref(), |domain| {
        let rest = domain
            .strip_suffix(V4_DOMAIN)
            .or_else(|| domain.strip_suffix(V6_DOMAIN))
            .filter(|rest| rest.is_empty() || rest.ends_with(b"."))
            .ok_or(ERR_NOT_A_REVERSED_SUBNET)?;

        if domain.ends_with(V4_DOMAIN) {
            let start = labels_start(rest, 4, |l| is_uint(l, 255, false));

            v4_prefix(&domain[start..])
        } else {
            let start = labels_start(rest, 32, |l| l.len() == 1 && hex_digit(l[0]).is_some());

            v6_prefix(&domain[start..])
        }
    })
}

/// Returns the start of the last labels that are good, but not of more than
/// `max`.  Each label has a dot at its end.
fn labels_start(labels: &[u8], max: usize, is_good: impl Fn(&[u8]) -> bool) -> usize {
    let mut start = labels.len();
    for _ in 0..max {
        let Some((_, before)) = labels[..start].split_last() else {
            break;
        };
        let label = before.iter().rposition(|&b| b == b'.').map_or(0, |i| i + 1);
        if !is_good(&before[label..]) {
            break;
        }
        start = label;
    }

    start
}

fn v4_prefix(arpa: &[u8]) -> Result<Prefix, Error> {
    let labels = &arpa[..arpa.len() - V4_DOMAIN.len()];
    let Some(labels) = labels.strip_suffix(b".") else {
        return if labels.is_empty() {
            Ok(Prefix::from_addr(Addr::V4_UNSPECIFIED, 0))
        } else {
            Err(ERR_NOT_A_REVERSED_SUBNET.into())
        };
    };

    let len = labels.split(|&b| b == b'.').count();
    if len > 4 {
        return Err(ERR_NOT_A_REVERSED_SUBNET.into());
    } else if len == 4 {
        return v4_addr(labels).map(|a| Prefix::from_addr(a, 32));
    }

    let mut ip = [0; 4];
    for (b, octet) in ip.iter_mut().zip(labels.rsplit(|&b| b == b'.')) {
        *b = strconv::parse_uint(octet, 10, 8)? as u8;
        if octet.len() > 1 && octet[0] == b'0' {
            let err = Error::msg("leading zero is forbidden at this position");

            return Err(bad(super::LABEL_DOMAIN, octet, err));
        }
    }

    Ok(Prefix::from_addr(Addr::from_4(ip), len as i32 * 8))
}

fn v6_prefix(arpa: &[u8]) -> Result<Prefix, Error> {
    if arpa.len() == V6_LEN {
        return v6_addr(arpa).map(|a| Prefix::from_addr(a, 128));
    } else if arpa.len() > V6_LEN {
        return Err(Error::msg(too_long(KIND, arpa.len(), V6_LEN)));
    }

    let labels = &arpa[..arpa.len() - V6_DOMAIN.len()];
    if !labels.len().is_multiple_of(2) {
        return Err(ERR_NOT_A_REVERSED_SUBNET.into());
    }

    let mut ip = [0; 16];
    for (i, label) in labels.rchunks_exact(2).enumerate() {
        if label[1] != b'.' {
            return Err(ERR_NOT_A_REVERSED_SUBNET.into());
        }
        ip[i / 2] |= nibble(label[0])? << if i % 2 == 0 { 4 } else { 0 };
    }

    Ok(Prefix::from_addr(
        Addr::from_16(ip),
        labels.len() as i32 * 2,
    ))
}
