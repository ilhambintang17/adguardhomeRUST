//! Options of the OPT record.

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{ERR_BUF, Error};
use crate::name::{self, Name};

pub const EDNS0_LLQ: u16 = 1;
pub const EDNS0_UL: u16 = 2;
pub const EDNS0_NSID: u16 = 3;
pub const EDNS0_ESU: u16 = 4;
pub const EDNS0_DAU: u16 = 5;
pub const EDNS0_DHU: u16 = 6;
pub const EDNS0_N3U: u16 = 7;
pub const EDNS0_SUBNET: u16 = 8;
pub const EDNS0_EXPIRE: u16 = 9;
pub const EDNS0_COOKIE: u16 = 10;
pub const EDNS0_TCP_KEEPALIVE: u16 = 11;
pub const EDNS0_PADDING: u16 = 12;
pub const EDNS0_EDE: u16 = 15;
pub const EDNS0_REPORTING: u16 = 18;
pub const EDNS0_ZONEVERSION: u16 = 19;

/// The client subnet option.  An IPv4 address of family 2 and an IPv6 address
/// of family 1 are accepted or refused by `pack` as in Go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subnet {
    pub family: u16,
    pub source_netmask: u8,
    pub source_scope: u8,
    pub address: Option<IpAddr>,
}

/// One option of an OPT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edns0 {
    Llq {
        version: u16,
        opcode: u16,
        error: u16,
        id: u64,
        lease_life: u32,
    },
    Ul {
        lease: u32,
        key_lease: u32,
    },
    Nsid(Vec<u8>),
    Esu(Vec<u8>),
    Dau(Vec<u8>),
    Dhu(Vec<u8>),
    N3u(Vec<u8>),
    Subnet(Subnet),
    /// `None` is an empty option.
    Expire(Option<u32>),
    Cookie(Vec<u8>),
    /// A timeout of 0 is left out.
    TcpKeepalive(u16),
    Padding(Vec<u8>),
    Ede {
        info_code: u16,
        extra_text: Vec<u8>,
    },
    Reporting(Name),
    ZoneVersion {
        label_count: u8,
        kind: u8,
        version: Vec<u8>,
    },
    Local {
        code: u16,
        data: Vec<u8>,
    },
}

/// The dotted form of an IPv4 address also in its IPv6 form, as `net.IP.String`.
pub(crate) fn ip_text(out: &mut Vec<u8>, ip: IpAddr) {
    // Writing to a `Vec` does not fail.
    let _ = write!(out, "{}", ip.to_canonical());
}

fn hex(out: &mut Vec<u8>, b: &[u8]) {
    for b in b {
        let _ = write!(out, "{b:02x}");
    }
}

/// Clears the bits of an address after the first `bits`.
pub(crate) fn mask<const N: usize>(mut ip: [u8; N], bits: u8) -> [u8; N] {
    for (i, b) in ip.iter_mut().enumerate() {
        let keep = usize::from(bits).saturating_sub(i * 8).min(8);
        *b &= (0xff00_u16 >> keep) as u8;
    }

    ip
}

fn be(b: &[u8]) -> u64 {
    b.iter().fold(0, |v, &b| v << 8 | u64::from(b))
}

impl Edns0 {
    /// Returns the option code.
    pub fn code(&self) -> u16 {
        match self {
            Self::Llq { .. } => EDNS0_LLQ,
            Self::Ul { .. } => EDNS0_UL,
            Self::Nsid(_) => EDNS0_NSID,
            Self::Esu(_) => EDNS0_ESU,
            Self::Dau(_) => EDNS0_DAU,
            Self::Dhu(_) => EDNS0_DHU,
            Self::N3u(_) => EDNS0_N3U,
            Self::Subnet(_) => EDNS0_SUBNET,
            Self::Expire(_) => EDNS0_EXPIRE,
            Self::Cookie(_) => EDNS0_COOKIE,
            Self::TcpKeepalive(_) => EDNS0_TCP_KEEPALIVE,
            Self::Padding(_) => EDNS0_PADDING,
            Self::Ede { .. } => EDNS0_EDE,
            Self::Reporting(_) => EDNS0_REPORTING,
            Self::ZoneVersion { .. } => EDNS0_ZONEVERSION,
            Self::Local { code, .. } => *code,
        }
    }

    pub(crate) fn unpack(code: u16, b: &[u8]) -> Result<Self, Error> {
        let short = || Error::new(ERR_BUF);
        let need = |n: usize| if b.len() < n { Err(short()) } else { Ok(()) };

        Ok(match code {
            EDNS0_LLQ => {
                need(18)?;
                Self::Llq {
                    version: be(&b[0..2]) as u16,
                    opcode: be(&b[2..4]) as u16,
                    error: be(&b[4..6]) as u16,
                    id: be(&b[6..14]),
                    lease_life: be(&b[14..18]) as u32,
                }
            }
            EDNS0_UL => {
                if b.len() != 4 && b.len() != 8 {
                    return Err(short());
                }
                Self::Ul {
                    lease: be(&b[..4]) as u32,
                    key_lease: be(&b[4..]) as u32,
                }
            }
            EDNS0_NSID => Self::Nsid(b.to_vec()),
            EDNS0_ESU => Self::Esu(b.to_vec()),
            EDNS0_DAU => Self::Dau(b.to_vec()),
            EDNS0_DHU => Self::Dhu(b.to_vec()),
            EDNS0_N3U => Self::N3u(b.to_vec()),
            EDNS0_SUBNET => Self::Subnet(unpack_subnet(b)?),
            EDNS0_EXPIRE => {
                if b.is_empty() {
                    Self::Expire(None)
                } else {
                    need(4)?;
                    Self::Expire(Some(be(&b[..4]) as u32))
                }
            }
            EDNS0_COOKIE => Self::Cookie(b.to_vec()),
            EDNS0_TCP_KEEPALIVE => match b.len() {
                0 => Self::TcpKeepalive(0),
                2 => Self::TcpKeepalive(be(b) as u16),
                n => {
                    return Err(Error::new(format!("length mismatch, want 0/2 but got {n}")));
                }
            },
            EDNS0_PADDING => Self::Padding(b.to_vec()),
            EDNS0_EDE => {
                need(2)?;
                Self::Ede {
                    info_code: be(&b[..2]) as u16,
                    extra_text: b[2..].to_vec(),
                }
            }
            EDNS0_REPORTING => Self::Reporting(
                name::unpack(b, 0)
                    .map_err(|e| e.wrap("bad agent domain"))?
                    .0,
            ),
            EDNS0_ZONEVERSION => {
                need(2)?;
                Self::ZoneVersion {
                    label_count: b[0],
                    kind: b[1],
                    version: b[2..].to_vec(),
                }
            }
            _ => Self::Local {
                code,
                data: b.to_vec(),
            },
        })
    }

    /// Returns the value of the option in wire form.
    pub(crate) fn pack(&self) -> Result<Vec<u8>, Error> {
        Ok(match self {
            Self::Llq {
                version,
                opcode,
                error,
                id,
                lease_life,
            } => {
                let mut b = Vec::with_capacity(18);
                b.extend_from_slice(&version.to_be_bytes());
                b.extend_from_slice(&opcode.to_be_bytes());
                b.extend_from_slice(&error.to_be_bytes());
                b.extend_from_slice(&id.to_be_bytes());
                b.extend_from_slice(&lease_life.to_be_bytes());
                b
            }
            Self::Ul { lease, key_lease } => {
                let mut b = lease.to_be_bytes().to_vec();
                if *key_lease != 0 {
                    b.extend_from_slice(&key_lease.to_be_bytes());
                }
                b
            }
            Self::Nsid(b)
            | Self::Esu(b)
            | Self::Dau(b)
            | Self::Dhu(b)
            | Self::N3u(b)
            | Self::Cookie(b)
            | Self::Padding(b)
            | Self::Local { data: b, .. } => b.clone(),
            Self::Subnet(s) => pack_subnet(s)?,
            Self::Expire(e) => e.map_or_else(Vec::new, |e| e.to_be_bytes().to_vec()),
            Self::TcpKeepalive(0) => vec![],
            Self::TcpKeepalive(t) => t.to_be_bytes().to_vec(),
            Self::Ede {
                info_code,
                extra_text,
            } => [&info_code.to_be_bytes()[..], extra_text].concat(),
            Self::Reporting(domain) => {
                let domain = name::fqdn(domain);
                let mut b = vec![0; 255];
                let n = name::pack(&domain, &mut b, 0, None, false)
                    .map_err(|e| e.wrap("bad agent domain"))?;
                b.truncate(n);
                b
            }
            Self::ZoneVersion {
                label_count,
                kind,
                version,
            } => [&[*label_count, *kind][..], version].concat(),
        })
    }

    /// Appends the line of the option in the text of an OPT record.
    pub(crate) fn line(&self, out: &mut Vec<u8>) {
        let title: &[u8] = match self {
            Self::Nsid(_) => b"NSID",
            Self::Subnet(_) => b"SUBNET",
            Self::Cookie(_) => b"COOKIE",
            Self::Expire(_) => b"EXPIRE",
            Self::TcpKeepalive(_) => b"KEEPALIVE",
            Self::Ul { .. } => b"UPDATE LEASE",
            Self::Llq { .. } => b"LONG LIVED QUERIES",
            Self::Dau(_) => b"DNSSEC ALGORITHM UNDERSTOOD",
            Self::Dhu(_) => b"DS HASH UNDERSTOOD",
            Self::N3u(_) => b"NSEC3 HASH UNDERSTOOD",
            Self::Local { .. } => b"LOCAL OPT",
            Self::Padding(_) => b"PADDING",
            Self::Ede { .. } => b"EDE",
            Self::Esu(_) => b"ESU",
            Self::Reporting(_) => b"REPORT-CHANNEL",
            Self::ZoneVersion { .. } => b"ZONEVERSION",
        };
        out.extend_from_slice(b"\n; ");
        out.extend_from_slice(title);
        out.extend_from_slice(b": ");
        self.text(out);
        if let Self::Nsid(b) = self {
            out.extend_from_slice(b"  ");
            for &b in b {
                let _ = write!(out, "({})", char::from(b));
            }
        }
    }

    /// Appends the text of the value, as the `String` method of the option.
    pub fn text(&self, out: &mut Vec<u8>) {
        match self {
            Self::Llq {
                version,
                opcode,
                error,
                id,
                lease_life,
            } => {
                let _ = write!(out, "{version} {opcode} {error} {id} {lease_life}");
            }
            Self::Ul { lease, key_lease } => {
                let _ = write!(out, "{lease} {key_lease}");
            }
            Self::Nsid(b) | Self::Cookie(b) => hex(out, b),
            Self::Esu(s) | Self::Reporting(s) => out.extend_from_slice(s),
            Self::ZoneVersion { version, .. } => out.extend_from_slice(version),
            Self::Dau(codes) => {
                for &c in codes {
                    out.push(b' ');
                    number_or_name(out, c.into(), algorithm_name(c));
                }
            }
            Self::Dhu(codes) | Self::N3u(codes) => {
                for &c in codes {
                    out.push(b' ');
                    number_or_name(out, c.into(), hash_name(c));
                }
            }
            Self::Subnet(s) => {
                match s.address {
                    None => out.extend_from_slice(b"<nil>"),
                    Some(ip) if ip.to_canonical().is_ipv4() => ip_text(out, ip),
                    Some(ip) => {
                        out.push(b'[');
                        ip_text(out, ip);
                        out.push(b']');
                    }
                }
                let _ = write!(out, "/{}/{}", s.source_netmask, s.source_scope);
            }
            Self::Expire(e) => {
                if let Some(e) = e {
                    let _ = write!(out, "{e}");
                }
            }
            Self::TcpKeepalive(t) => {
                out.extend_from_slice(b"use tcp keep-alive");
                if *t == 0 {
                    out.extend_from_slice(b", timeout omitted");
                } else {
                    let _ = write!(out, ", timeout {}ms", t.wrapping_mul(100));
                }
            }
            Self::Padding(b) => {
                for b in b {
                    let _ = write!(out, "{b:02X}");
                }
            }
            Self::Ede {
                info_code,
                extra_text,
            } => {
                let _ = write!(out, "{info_code}");
                if let Some(s) = EDE_NAMES.get(usize::from(*info_code)) {
                    let _ = write!(out, " ({s})");
                }
                out.extend_from_slice(b": (");
                out.extend_from_slice(extra_text);
                out.push(b')');
            }
            Self::Local { code, data } => {
                let _ = write!(out, "{code}:0x");
                hex(out, data);
            }
        }
    }
}

fn unpack_subnet(b: &[u8]) -> Result<Subnet, Error> {
    if b.len() < 4 {
        return Err(Error::new(ERR_BUF));
    }
    let family = be(&b[..2]) as u16;
    let (source_netmask, source_scope) = (b[2], b[3]);
    let rest = &b[4..];
    let address = match family {
        0 => {
            if source_netmask != 0 {
                return Err(Error::new("bad address family"));
            }
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        1 => {
            if source_netmask > 32 || source_scope > 32 {
                return Err(Error::new("bad netmask"));
            }
            let mut a = [0; 4];
            let n = rest.len().min(4);
            a[..n].copy_from_slice(&rest[..n]);
            IpAddr::V4(a.into())
        }
        2 => {
            if source_netmask > 128 || source_scope > 128 {
                return Err(Error::new("bad netmask"));
            }
            let mut a = [0; 16];
            let n = rest.len().min(16);
            a[..n].copy_from_slice(&rest[..n]);
            IpAddr::V6(a.into())
        }
        _ => return Err(Error::new("bad address family")),
    };

    Ok(Subnet {
        family,
        source_netmask,
        source_scope,
        address: Some(address),
    })
}

fn pack_subnet(s: &Subnet) -> Result<Vec<u8>, Error> {
    let bits = s.source_netmask;
    let address: Vec<u8> = match s.family {
        0 => {
            if bits != 0 {
                return Err(Error::new("bad address family"));
            }
            return Ok(vec![0, 0, 0, s.source_scope]);
        }
        1 => {
            if bits > 32 {
                return Err(Error::new("bad netmask"));
            }
            let ip = match s.address.map(|a| a.to_canonical()) {
                Some(IpAddr::V4(ip)) => ip,
                _ => return Err(Error::new("bad address")),
            };
            mask(ip.octets(), bits).to_vec()
        }
        2 => {
            if bits > 128 {
                return Err(Error::new("bad netmask"));
            }
            let ip: Ipv6Addr = match s.address {
                Some(IpAddr::V6(ip)) => ip,
                _ => return Err(Error::new("bad address")),
            };
            mask(ip.octets(), bits).to_vec()
        }
        _ => return Err(Error::new("bad address family")),
    };

    let mut b = s.family.to_be_bytes().to_vec();
    b.extend_from_slice(&[bits, s.source_scope]);
    b.extend_from_slice(&address[..usize::from(bits).div_ceil(8)]);

    Ok(b)
}

pub(crate) fn number_or_name(out: &mut Vec<u8>, number: u64, name: Option<&str>) {
    match name {
        Some(name) => out.extend_from_slice(name.as_bytes()),
        None => {
            let _ = write!(out, "{number}");
        }
    }
}

pub(crate) fn algorithm_name(a: u8) -> Option<&'static str> {
    Some(match a {
        1 => "RSAMD5",
        2 => "DH",
        3 => "DSA",
        5 => "RSASHA1",
        6 => "DSA-NSEC3-SHA1",
        7 => "RSASHA1-NSEC3-SHA1",
        8 => "RSASHA256",
        10 => "RSASHA512",
        12 => "ECC-GOST",
        13 => "ECDSAP256SHA256",
        14 => "ECDSAP384SHA384",
        15 => "ED25519",
        16 => "ED448",
        252 => "INDIRECT",
        253 => "PRIVATEDNS",
        254 => "PRIVATEOID",
        _ => return None,
    })
}

fn hash_name(h: u8) -> Option<&'static str> {
    Some(match h {
        1 => "SHA1",
        2 => "SHA256",
        3 => "GOST94",
        4 => "SHA384",
        5 => "SHA512",
        _ => return None,
    })
}

/// Names of the extended error codes, from 0.
const EDE_NAMES: [&str; 31] = [
    "Other",
    "Unsupported DNSKEY Algorithm",
    "Unsupported DS Digest Type",
    "Stale Answer",
    "Forged Answer",
    "DNSSEC Indeterminate",
    "DNSSEC Bogus",
    "Signature Expired",
    "Signature Not Yet Valid",
    "DNSKEY Missing",
    "RRSIGs Missing",
    "No Zone Key Bit Set",
    "NSEC Missing",
    "Cached Error",
    "Not Ready",
    "Blocked",
    "Censored",
    "Filtered",
    "Prohibited",
    "Stale NXDOMAIN Answer",
    "Not Authoritative",
    "Not Supported",
    "No Reachable Authority",
    "Network Error",
    "Invalid Data",
    "Signature Expired Before Valid",
    "Too Early",
    "Unsupported NSEC3 Iterations Value",
    "Unable To Conform To Policy",
    "Synthesized",
    "Invalid Query Type",
];
