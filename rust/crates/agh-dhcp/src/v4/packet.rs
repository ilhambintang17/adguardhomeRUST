//! DHCPv4 wire format with the behaviour of `insomniacslk/dhcp`.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::{Error, Result};

const COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const HEADER_LEN: usize = 236;

/// A decoded DHCPv4 message. Repeated options are concatenated (RFC 3396).
#[derive(Debug)]
pub(crate) struct Packet {
    pub op: u8,
    pub htype: u8,
    pub xid: [u8; 4],
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    /// At most 16 bytes.
    pub chaddr: Vec<u8>,
    pub options: BTreeMap<u8, Vec<u8>>,
}

impl Packet {
    pub fn parse(data: &[u8]) -> Result<Self> {
        let invalid = |reason: &str| Error::InvalidPacket(format!("dhcpv4: {reason}"));
        let header = data
            .get(..HEADER_LEN + 4)
            .ok_or_else(|| invalid("truncated header or cookie"))?;
        if header[HEADER_LEN..] != COOKIE {
            return Err(invalid("invalid magic cookie"));
        }

        let mut options: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
        let mut rest = &data[HEADER_LEN + 4..];
        // An empty option area is accepted without the End option.
        let mut ended = rest.is_empty();
        while let [code, tail @ ..] = rest {
            rest = tail;
            match code {
                0 => continue,
                255 => {
                    ended = true;
                    break;
                }
                _ => {}
            }
            let [length, tail @ ..] = rest else {
                return Err(invalid("truncated option length"));
            };
            let value = tail
                .get(..usize::from(*length))
                .ok_or_else(|| invalid("truncated option value"))?;
            options.entry(*code).or_default().extend_from_slice(value);
            rest = &tail[value.len()..];
        }
        if !ended {
            return Err(invalid("missing end option"));
        }

        let addr =
            |at: usize| Ipv4Addr::new(header[at], header[at + 1], header[at + 2], header[at + 3]);

        Ok(Self {
            op: header[0],
            htype: header[1],
            xid: [header[4], header[5], header[6], header[7]],
            flags: u16::from_be_bytes([header[10], header[11]]),
            ciaddr: addr(12),
            giaddr: addr(24),
            chaddr: header[28..28 + usize::from(header[2].min(16))].to_vec(),
            options,
        })
    }

    pub fn option(&self, code: u8) -> Option<&[u8]> {
        self.options.get(&code).map(Vec::as_slice)
    }

    /// An option holding exactly one address.
    pub fn option_ipv4(&self, code: u8) -> Option<Ipv4Addr> {
        let bytes: [u8; 4] = self.option(code)?.try_into().ok()?;

        Some(bytes.into())
    }

    pub fn message_type(&self) -> u8 {
        match self.option(53) {
            Some([kind]) => *kind,
            _ => 0,
        }
    }

    pub fn is_broadcast(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    /// The reply of `NewReplyFromRequest` for this request.
    pub fn reply(&self) -> Reply {
        let mut options = BTreeMap::new();
        for code in [61, 82] {
            // Go's option parser accumulates with append(nil, data...). An
            // empty option therefore remains nil and WithOptionCopied omits it.
            if let Some(value) = self.options.get(&code).filter(|value| !value.is_empty()) {
                options.insert(code, value.clone());
            }
        }

        Reply {
            op: if self.op == 1 { 2 } else { 1 },
            htype: self.htype,
            xid: self.xid,
            flags: self.flags,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: self.giaddr,
            chaddr: self.chaddr.clone(),
            options,
        }
    }
}

/// A broadcast DHCPDISCOVER with the client identifier and host name.
pub(crate) fn discovery(mac: &[u8], xid: [u8; 4], hostname: &str) -> Vec<u8> {
    let options = BTreeMap::from([
        (12, hostname.as_bytes().to_vec()),
        (53, vec![1]),
        (55, vec![1, 3, 15, 6]),
        (61, mac.to_vec()),
    ]);

    Reply {
        op: 1,
        htype: 1,
        xid,
        flags: 0x8000,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        chaddr: mac.to_vec(),
        options,
    }
    .to_bytes()
}

/// A DHCPv4 reply under construction.
#[derive(Debug)]
pub(crate) struct Reply {
    op: u8,
    htype: u8,
    xid: [u8; 4],
    pub flags: u16,
    pub yiaddr: Ipv4Addr,
    giaddr: Ipv4Addr,
    chaddr: Vec<u8>,
    pub options: BTreeMap<u8, Vec<u8>>,
}

impl Reply {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0; HEADER_LEN];
        out[0] = self.op;
        out[1] = self.htype;
        out[2] = self.chaddr.len().min(16) as u8;
        out[4..8].copy_from_slice(&self.xid);
        out[10..12].copy_from_slice(&self.flags.to_be_bytes());
        out[16..20].copy_from_slice(&self.yiaddr.octets());
        out[24..28].copy_from_slice(&self.giaddr.octets());
        let len = self.chaddr.len().min(16);
        out[28..28 + len].copy_from_slice(&self.chaddr[..len]);
        out.extend_from_slice(&COOKIE);

        // Ascending codes, relay agent information last.
        let regular = self.options.iter().filter(|(code, _)| **code != 82);
        for (&code, value) in regular.chain(self.options.get_key_value(&82)) {
            if code == 0 || code == 255 {
                continue;
            }
            if value.is_empty() {
                out.extend_from_slice(&[code, 0]);
            }
            for chunk in value.chunks(255) {
                out.extend_from_slice(&[code, chunk.len() as u8]);
                out.extend_from_slice(chunk);
            }
        }
        out.push(255);
        out.resize(out.len().max(300), 0);

        out
    }
}
