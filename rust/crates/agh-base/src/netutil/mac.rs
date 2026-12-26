//! Hardware addresses.

use std::fmt::{self, Display};
use std::str::FromStr;

use super::{AddrError, AddrErrorKind, bad};
use crate::error::Error;

/// The most bytes in a hardware address, an InfiniBand link-layer address.
const MAX_LEN: usize = 20;

/// A valid hardware address of 6, 8, or 20 bytes.  Unlike `net.HardwareAddr`, it
/// can be copied and used as a key of a map.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac {
    // Unused bytes are zero.  The bytes come first to have the order of slices,
    // together with the length.
    bytes: [u8; MAX_LEN],
    len: u8,
}

impl Mac {
    /// Takes the bytes of an address, with the error of [`validate_mac`].
    pub fn from_slice(b: &[u8]) -> Result<Self, Error> {
        validate_mac(b)?;

        let mut bytes = [0; MAX_LEN];
        bytes[..b.len()].copy_from_slice(b);

        Ok(Self {
            bytes,
            len: b.len() as u8,
        })
    }

    /// Parses text such as `00:00:5e:00:53:01`, `00-00-5e-00-53-01`,
    /// `0000.5e00.5301`, or `00005e005301`, `net.ParseMAC`.
    pub fn parse(s: &str) -> Result<Self, AddrError> {
        parse_bytes(s.as_bytes())
            .and_then(|b| Self::from_slice(&b).ok())
            .ok_or_else(|| AddrError {
                kind: AddrErrorKind::InvalidMac,
                addr: s.to_owned(),
            })
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len.into()]
    }
}

fn parse_bytes(s: &[u8]) -> Option<Vec<u8>> {
    let (group, sep) = match s {
        [_, _, sep @ (b':' | b'-'), ..] => (2, Some(*sep)),
        [_, _, _, _, b'.', ..] => (4, Some(b'.')),
        _ => (s.len(), None),
    };

    let mut out = Vec::with_capacity(MAX_LEN);
    for part in s.chunks(group + 1) {
        let hex = match (part.get(group), sep) {
            (None, _) => part,
            (Some(&b), Some(sep)) if b == sep => &part[..group],
            _ => return None,
        };
        if hex.len() != group {
            return None;
        }
        for pair in hex.chunks(2) {
            let &[hi, lo] = pair else { return None };
            out.push(hex_digit(hi)? << 4 | hex_digit(lo)?);
        }
    }

    // A separator at the end has no group after it.
    (sep.is_none() || s.last() != sep.as_ref()).then_some(out)
}

pub(super) fn hex_digit(b: u8) -> Option<u8> {
    char::from(b).to_digit(16).map(|d| d as u8)
}

impl Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&format_mac(self.as_bytes()))
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Display::fmt(self, f)
    }
}

impl FromStr for Mac {
    type Err = AddrError;

    fn from_str(s: &str) -> Result<Self, AddrError> {
        Self::parse(s)
    }
}

/// The text of the bytes of a hardware address of any length,
/// `net.HardwareAddr.String`.
pub fn format_mac(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut s = String::with_capacity(b.len() * 3);
    for (i, b) in b.iter().enumerate() {
        if i > 0 {
            s.push(':');
        }
        s.push(HEX[usize::from(b >> 4)].into());
        s.push(HEX[usize::from(b & 0xf)].into());
    }

    s
}

/// Checks the length of a hardware address.
pub fn validate_mac(b: &[u8]) -> Result<(), Error> {
    let text = match b.len() {
        6 | 8 | 20 => return Ok(()),
        0 => "mac address is empty".to_owned(),
        n => format!("bad mac address length {n}, allowed: [6 8 20]"),
    };

    Err(bad(
        "mac address",
        format_mac(b).as_bytes(),
        Error::msg(text),
    ))
}

/// A quick check before [`Mac::parse`].  Like the original, it also accepts 20
/// bytes separated by dots, which [`Mac::parse`] refuses.
pub fn is_valid_mac_string(s: &[u8]) -> bool {
    let (group, seps): (usize, &[u8]) = match s.len() {
        n @ (12 | 16 | 40) => (n, b""),
        17 | 23 => (2, b":-"),
        59 => (2, b":-."),
        14 | 19 | 49 => (4, b"."),
        _ => return false,
    };
    let sep = s.get(group);

    sep.is_none_or(|b| seps.contains(b))
        && s.chunks(group + 1).all(|part| {
            part[..group].iter().all(u8::is_ascii_hexdigit)
                && part.get(group).is_none_or(|b| Some(b) == sep)
        })
}
