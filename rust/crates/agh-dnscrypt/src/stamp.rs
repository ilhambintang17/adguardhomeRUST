use std::{borrow::Cow, net::IpAddr};

use base64::{
    Engine as _, alphabet,
    engine::{
        DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig, general_purpose::URL_SAFE_NO_PAD,
    },
};

use crate::Error;

const PREFIX: &str = "sdns://";
const DECODER: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

/// Upstream protocol carried in a DNS stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StampProtocol {
    Plain = 0,
    DnsCrypt = 1,
    Doh = 2,
    Dot = 3,
    Doq = 4,
}

impl StampProtocol {
    const fn port_suffix(self) -> &'static str {
        match self {
            Self::Plain => ":53",
            Self::DnsCrypt | Self::Doh => ":443",
            Self::Dot => ":843",
            Self::Doq => ":784",
        }
    }
}

/// A DNS stamp following `dnsstamps` v1.0.3. Text fields retain their wire bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub protocol: StampProtocol,
    pub properties: u64,
    pub address: Vec<u8>,
    pub provider: Vec<u8>,
    pub public_key: Vec<u8>,
    pub hashes: Vec<Vec<u8>>,
    pub path: Vec<u8>,
}

impl Stamp {
    /// Parses an `sdns://` address and applies its protocol's default port.
    pub fn decode(stamp: &str) -> Result<Self, Error> {
        use StampProtocol::{DnsCrypt, Doh, Doq, Dot, Plain};
        let input = stamp
            .strip_prefix(PREFIX)
            .ok_or_else(|| Error::msg("stamps are expected to start with sdns://"))?;
        let wire = decode_base64(input)?;
        let (protocol, minimum) = match wire.first() {
            None => return Err(Error::msg("stamp is too short")),
            Some(0) => (Plain, 17),
            Some(1) => (DnsCrypt, 66),
            Some(2) => (Doh, 22),
            Some(3) => (Dot, 22),
            Some(4) => (Doq, 22),
            Some(_) => return Err(Error::msg("unsupported stamp version or protocol")),
        };
        if wire.len() < minimum {
            return Err(if protocol == Plain {
                Error::msg(format!("stamp is too short: len={}", wire.len()))
            } else {
                Error::msg("stamp is too short")
            });
        }
        let properties = u64::from_le_bytes(wire[1..9].try_into().map_err(|_| invalid())?);
        let mut body = &wire[9..];
        let mut address = field(&mut body, 0xff)?.to_vec();
        let mut stamp = Self {
            protocol,
            properties,
            address: Vec::new(),
            provider: Vec::new(),
            public_key: Vec::new(),
            hashes: Vec::new(),
            path: Vec::new(),
        };
        match protocol {
            Plain => {}
            DnsCrypt => {
                stamp.public_key = field(&mut body, 0xff)?.to_vec();
                stamp.provider = field(&mut body, 0xff)?.to_vec();
            }
            Doh | Dot | Doq => {
                loop {
                    let length = *body.first().ok_or_else(invalid)?;
                    let hash = field(&mut body, 0x7f)?;
                    if !hash.is_empty() {
                        stamp.hashes.push(hash.to_vec());
                    }
                    if length & 0x80 == 0 {
                        break;
                    }
                }
                stamp.provider = field(&mut body, 0xff)?.to_vec();
                if protocol == Doh {
                    stamp.path = field(&mut body, 0xff)?.to_vec();
                }
            }
        }
        if !body.is_empty() {
            return Err(Error::msg("invalid stamp (garbage after end)"));
        }
        if std::str::from_utf8(&address).is_ok_and(|s| {
            s.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .is_ok()
        }) {
            address.extend_from_slice(protocol.port_suffix().as_bytes());
        }
        stamp.address = address;

        Ok(stamp)
    }

    /// Serializes the stamp. Standard ports are omitted as in `dnsstamps`.
    pub fn encode(&self) -> String {
        use StampProtocol::{DnsCrypt, Doh, Doq, Dot, Plain};
        let mut wire = vec![self.protocol as u8];
        wire.extend_from_slice(&self.properties.to_le_bytes());
        let address = self
            .address
            .strip_suffix(self.protocol.port_suffix().as_bytes())
            .unwrap_or(&self.address);
        put_field(&mut wire, address, 0);
        match self.protocol {
            Plain => {}
            DnsCrypt => {
                put_field(&mut wire, &self.public_key, 0);
                put_field(&mut wire, &self.provider, 0);
            }
            Doh | Dot | Doq => {
                if self.hashes.is_empty() {
                    wire.push(0);
                } else {
                    for (i, hash) in self.hashes.iter().enumerate() {
                        let continued = if i + 1 < self.hashes.len() { 0x80 } else { 0 };
                        put_field(&mut wire, hash, continued);
                    }
                }
                put_field(&mut wire, &self.provider, 0);
                if self.protocol == Doh {
                    put_field(&mut wire, &self.path, 0);
                }
            }
        }
        let mut encoded = String::from(PREFIX);
        URL_SAFE_NO_PAD.encode_string(wire, &mut encoded);

        encoded
    }
}

fn invalid() -> Error {
    Error::msg("invalid stamp")
}

fn field<'a>(body: &mut &'a [u8], mask: u8) -> Result<&'a [u8], Error> {
    let (&size, rest) = body.split_first().ok_or_else(invalid)?;
    let (value, tail) = rest
        .split_at_checked(usize::from(size & mask))
        .ok_or_else(invalid)?;
    *body = tail;
    Ok(value)
}

fn put_field(out: &mut Vec<u8>, bytes: &[u8], prefix: u8) {
    out.push(bytes.len() as u8 | prefix);
    out.extend_from_slice(bytes);
}

fn decode_base64(input: &str) -> Result<Vec<u8>, Error> {
    fn corrupt(i: usize) -> Error {
        Error::msg(format!("illegal base64 data at input byte {i}"))
    }
    let mut valid = 0;
    for (i, b) in input.bytes().enumerate() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => valid += 1,
            b'\r' | b'\n' => {}
            _ => return Err(corrupt(i)),
        }
    }
    if valid % 4 == 1 {
        return Err(corrupt(input.len() - 1));
    }
    let input: Cow<'_, str> = if valid == input.len() {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(input.replace(['\r', '\n'], ""))
    };
    DECODER
        .decode(input.as_bytes())
        .map_err(|_| corrupt(input.len()))
}
