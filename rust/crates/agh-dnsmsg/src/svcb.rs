//! Parameters of SVCB and HTTPS records.

use std::io::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::edns::ip_text;
use crate::error::Error;
use crate::name::push_escaped_byte;

pub const SVCB_MANDATORY: u16 = 0;
pub const SVCB_ALPN: u16 = 1;
pub const SVCB_NO_DEFAULT_ALPN: u16 = 2;
pub const SVCB_PORT: u16 = 3;
pub const SVCB_IPV4HINT: u16 = 4;
pub const SVCB_ECHCONFIG: u16 = 5;
pub const SVCB_IPV6HINT: u16 = 6;
pub const SVCB_DOHPATH: u16 = 7;
pub const SVCB_OHTTP: u16 = 8;
const SVCB_RESERVED: u16 = 65535;

/// One key and value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SvcbParam {
    Mandatory(Vec<u16>),
    Alpn(Vec<Vec<u8>>),
    NoDefaultAlpn,
    Port(u16),
    Ipv4Hint(Vec<Ipv4Addr>),
    EchConfig(Vec<u8>),
    Ipv6Hint(Vec<Ipv6Addr>),
    DohPath(Vec<u8>),
    Ohttp,
    Local { key: u16, data: Vec<u8> },
}

/// The name of a key, as `dns.SVCBKey.String`.
pub fn svcb_key_text(out: &mut Vec<u8>, key: u16) {
    let name = match key {
        SVCB_MANDATORY => "mandatory",
        SVCB_ALPN => "alpn",
        SVCB_NO_DEFAULT_ALPN => "no-default-alpn",
        SVCB_PORT => "port",
        SVCB_IPV4HINT => "ipv4hint",
        SVCB_ECHCONFIG => "ech",
        SVCB_IPV6HINT => "ipv6hint",
        SVCB_DOHPATH => "dohpath",
        SVCB_OHTTP => "ohttp",
        SVCB_RESERVED => "",
        _ => {
            // Writing to a `Vec` does not fail.
            let _ = write!(out, "key{key}");
            return;
        }
    };
    out.extend_from_slice(name.as_bytes());
}

fn param_text(out: &mut Vec<u8>, s: &[u8]) {
    for &b in s {
        match b {
            b'"' | b';' | b' ' | b'\\' => out.extend_from_slice(&[b'\\', b]),
            b' '..=b'~' => out.push(b),
            _ => push_escaped_byte(out, b),
        }
    }
}

impl SvcbParam {
    /// Returns the key.
    pub fn key(&self) -> u16 {
        match self {
            Self::Mandatory(_) => SVCB_MANDATORY,
            Self::Alpn(_) => SVCB_ALPN,
            Self::NoDefaultAlpn => SVCB_NO_DEFAULT_ALPN,
            Self::Port(_) => SVCB_PORT,
            Self::Ipv4Hint(_) => SVCB_IPV4HINT,
            Self::EchConfig(_) => SVCB_ECHCONFIG,
            Self::Ipv6Hint(_) => SVCB_IPV6HINT,
            Self::DohPath(_) => SVCB_DOHPATH,
            Self::Ohttp => SVCB_OHTTP,
            Self::Local { key, .. } => *key,
        }
    }

    pub(crate) fn unpack(key: u16, b: &[u8]) -> Result<Self, Error> {
        let be16 = |c: &[u8]| u16::from_be_bytes([c[0], c[1]]);
        Ok(match key {
            SVCB_RESERVED => return Err(Error::new("dns: bad SVCB key")),
            SVCB_MANDATORY => {
                if !b.len().is_multiple_of(2) {
                    return Err(Error::new(
                        "bad svcbmandatory: value length is not a multiple of 2",
                    ));
                }
                Self::Mandatory(b.chunks_exact(2).map(be16).collect())
            }
            SVCB_ALPN => {
                let mut alpn = vec![];
                let mut rest = b;
                while let [n, tail @ ..] = rest {
                    let Some((id, tail)) = tail.split_at_checked(usize::from(*n)) else {
                        return Err(Error::new("bad svcbalpn: alpn array overflowing"));
                    };
                    alpn.push(id.to_vec());
                    rest = tail;
                }
                Self::Alpn(alpn)
            }
            SVCB_NO_DEFAULT_ALPN => {
                if !b.is_empty() {
                    return Err(Error::new(
                        "bad svcbnodefaultalpn: no-default-alpn must have no value",
                    ));
                }
                Self::NoDefaultAlpn
            }
            SVCB_PORT => {
                if b.len() != 2 {
                    return Err(Error::new(
                        "bad svcbport: port length is not exactly 2 octets",
                    ));
                }
                Self::Port(be16(b))
            }
            SVCB_IPV4HINT => {
                if b.is_empty() || !b.len().is_multiple_of(4) {
                    return Err(Error::new(
                        "bad svcbipv4hint: ipv4 address byte array length is not a multiple of 4",
                    ));
                }
                Self::Ipv4Hint(
                    b.chunks_exact(4)
                        .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
                        .collect(),
                )
            }
            SVCB_ECHCONFIG => Self::EchConfig(b.to_vec()),
            SVCB_IPV6HINT => {
                if b.is_empty() || !b.len().is_multiple_of(16) {
                    return Err(Error::new(
                        "bas svcbipv6hint: ipv6 address byte array length not a multiple of 16",
                    ));
                }
                let mut hint = Vec::with_capacity(b.len() / 16);
                for c in b.chunks_exact(16) {
                    let mut a = [0; 16];
                    a.copy_from_slice(c);
                    let ip = Ipv6Addr::from(a);
                    if ip.to_ipv4_mapped().is_some() {
                        return Err(Error::new("bad svcbipv6hint: expected ipv6, got ipv4"));
                    }
                    hint.push(ip);
                }
                Self::Ipv6Hint(hint)
            }
            SVCB_DOHPATH => Self::DohPath(b.to_vec()),
            SVCB_OHTTP => {
                if !b.is_empty() {
                    return Err(Error::new("bad svcbotthp: svcbotthp must have no value"));
                }
                Self::Ohttp
            }
            _ => Self::Local {
                key,
                data: b.to_vec(),
            },
        })
    }

    /// The length of the value, as the `len` method of the parameter.
    pub(crate) fn wire_len(&self) -> usize {
        match self {
            Self::Mandatory(c) => 2 * c.len(),
            Self::Alpn(a) => a.iter().map(|a| 1 + a.len()).sum(),
            Self::NoDefaultAlpn | Self::Ohttp => 0,
            Self::Port(_) => 2,
            Self::Ipv4Hint(h) => 4 * h.len(),
            Self::Ipv6Hint(h) => 16 * h.len(),
            Self::EchConfig(b) | Self::DohPath(b) | Self::Local { data: b, .. } => b.len(),
        }
    }

    pub(crate) fn pack(&self) -> Result<Vec<u8>, Error> {
        Ok(match self {
            Self::Mandatory(codes) => {
                let mut codes = codes.clone();
                codes.sort_unstable();
                codes.iter().flat_map(|c| c.to_be_bytes()).collect()
            }
            Self::Alpn(alpn) => {
                let mut b = Vec::with_capacity(self.wire_len());
                for id in alpn {
                    if id.is_empty() {
                        return Err(Error::new("bad svcbalpn: empty alpn-id"));
                    }
                    let Ok(n) = u8::try_from(id.len()) else {
                        return Err(Error::new("bad svcbalpn: alpn-id too long"));
                    };
                    b.push(n);
                    b.extend_from_slice(id);
                }
                b
            }
            Self::NoDefaultAlpn | Self::Ohttp => vec![],
            Self::Port(p) => p.to_be_bytes().to_vec(),
            Self::Ipv4Hint(h) => h.iter().flat_map(|ip| ip.octets()).collect(),
            Self::Ipv6Hint(h) => {
                if h.iter().any(|ip| ip.to_ipv4_mapped().is_some()) {
                    return Err(Error::new("bad svcbipv6hint: expected ipv6, hint is ipv4"));
                }
                h.iter().flat_map(|ip| ip.octets()).collect()
            }
            Self::EchConfig(b) | Self::DohPath(b) | Self::Local { data: b, .. } => b.clone(),
        })
    }

    /// Appends the text of the value.
    pub fn text(&self, out: &mut Vec<u8>) {
        match self {
            Self::Mandatory(codes) => {
                for (i, &c) in codes.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    svcb_key_text(out, c);
                }
            }
            Self::Alpn(alpn) => {
                for (i, id) in alpn.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    for &b in id {
                        match b {
                            b'"' | b';' | b' ' => out.extend_from_slice(&[b'\\', b]),
                            b',' => out.extend_from_slice(br"\\\044"),
                            b'\\' => out.extend_from_slice(br"\\\092"),
                            b' '..=b'~' => out.push(b),
                            _ => push_escaped_byte(out, b),
                        }
                    }
                }
            }
            Self::NoDefaultAlpn | Self::Ohttp => {}
            Self::Port(p) => {
                let _ = write!(out, "{p}");
            }
            Self::Ipv4Hint(h) => {
                for (i, &ip) in h.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    ip_text(out, ip.into());
                }
            }
            Self::Ipv6Hint(h) => {
                if h.iter().any(|ip| ip.to_ipv4_mapped().is_some()) {
                    out.extend_from_slice(b"<nil>");
                    return;
                }
                for (i, &ip) in h.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    ip_text(out, ip.into());
                }
            }
            Self::EchConfig(b) => crate::encoding::base64(out, b),
            Self::DohPath(b) | Self::Local { data: b, .. } => param_text(out, b),
        }
    }
}
