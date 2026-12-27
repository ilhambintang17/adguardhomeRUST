//! DHCPv6 decoding with the acceptance rules of `insomniacslk/dhcp`: a message
//! that the original cannot decode is dropped.

use crate::{Error, Result};

pub(crate) const CLIENT_ID: u16 = 1;
pub(crate) const SERVER_ID: u16 = 2;
pub(crate) const IA_NA: u16 = 3;
pub(crate) const IA_ADDRESS: u16 = 5;
pub(crate) const ORO: u16 = 6;
pub(crate) const RELAY_MESSAGE: u16 = 9;
pub(crate) const FQDN: u16 = 39;
const CLIENT_LINK_LAYER: u16 = 79;

pub(crate) const RELAY_FORWARD: u8 = 12;
pub(crate) const RELAY_REPLY: u8 = 13;
/// Bounds the recursion through relayed and encapsulated messages.
const MAX_DEPTH: u8 = 32;

/// An option: its code and its data.
pub(crate) type Opt<'a> = (u16, &'a [u8]);

pub(crate) fn find<'a>(options: &[Opt<'a>], code: u16) -> Option<&'a [u8]> {
    options.iter().find(|o| o.0 == code).map(|o| o.1)
}

/// A client message, possibly taken out of relay messages.
pub(crate) struct Message<'a> {
    pub kind: u8,
    pub xid: [u8; 3],
    pub options: Vec<Opt<'a>>,
    /// For a relayed message, the address the relay names for the client, or
    /// the one in its peer address.
    pub relay_mac: Option<Vec<u8>>,
}

fn fail(reason: &str) -> Error {
    Error::InvalidPacket(format!("dhcpv6: {reason}"))
}

/// `dhcpv6.FromBytes` followed by `GetInnerMessage`.
pub(crate) fn message(data: &[u8]) -> Result<Message<'_>> {
    validate_message(data, 0)?;

    let mut current = data;
    let mut innermost_relay = None;
    loop {
        match current.first() {
            Some(&(RELAY_FORWARD | RELAY_REPLY)) => {
                let options = split(current.get(34..).unwrap_or_default())?;
                innermost_relay = Some(current);
                current = find(&options, RELAY_MESSAGE).ok_or_else(|| fail("no relay message"))?;
            }
            _ => break,
        }
    }
    let [kind, a, b, c, rest @ ..] = current else {
        return Err(fail("truncated message header"));
    };

    let relay_mac = match innermost_relay {
        None => None,
        Some(relay) => {
            let options = split(relay.get(34..).unwrap_or_default())?;
            find(&options, CLIENT_LINK_LAYER)
                .and_then(|d| d.get(2..))
                .map(<[u8]>::to_vec)
                .or_else(|| eui64_mac(relay.get(18..34)?))
        }
    };

    Ok(Message {
        kind: *kind,
        xid: [*a, *b, *c],
        options: split(rest)?,
        relay_mac,
    })
}

/// `GetMacAddressFromEUI64`.
fn eui64_mac(ip: &[u8]) -> Option<Vec<u8>> {
    let ip: &[u8; 16] = ip.try_into().ok()?;
    let link_local = ip[0] == 0xfe && ip[1] & 0xc0 == 0x80;
    if !link_local || ip[11] != 0xff || ip[12] != 0xfe {
        return None;
    }

    Some(vec![ip[8] ^ 2, ip[9], ip[10], ip[13], ip[14], ip[15]])
}

/// Splits an option area; `Options.FromBytes` refuses trailing bytes.
pub(crate) fn split(mut data: &[u8]) -> Result<Vec<Opt<'_>>> {
    let mut options = Vec::new();
    while let [a, b, c, d, rest @ ..] = data {
        let length = usize::from(u16::from_be_bytes([*c, *d]));
        let value = rest
            .get(..length)
            .ok_or_else(|| fail("truncated option value"))?;
        options.push((u16::from_be_bytes([*a, *b]), value));
        data = &rest[length..];
    }
    if !data.is_empty() {
        return Err(fail("truncated option header"));
    }

    Ok(options)
}

fn validate_message(data: &[u8], depth: u8) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(fail("messages nested too deeply"));
    }
    let Some(&kind) = data.first() else {
        return Err(fail("truncated message header"));
    };
    let header = if kind == RELAY_FORWARD || kind == RELAY_REPLY {
        34
    } else {
        4
    };
    let options = data
        .get(header..)
        .ok_or_else(|| fail("truncated message header"))?;

    validate_options(options, depth)
}

fn validate_options(data: &[u8], depth: u8) -> Result<()> {
    for (code, value) in split(data)? {
        validate(code, value, depth)?;
    }

    Ok(())
}

fn require(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(fail("invalid option"))
    }
}

/// The `FromBytes` of the option with `code`.
fn validate(code: u16, data: &[u8], depth: u8) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(fail("options nested too deeply"));
    }
    let nested = |from: usize| match data.get(from..) {
        Some(rest) => validate_options(rest, depth + 1),
        None => Err(fail("truncated option")),
    };
    match code {
        CLIENT_ID | SERVER_ID => require(valid_duid(data)),
        // IA_NA, IA_PD.
        IA_NA | 25 => nested(12),
        // IA_TA.
        4 => nested(4),
        IA_ADDRESS => nested(24),
        // IA Prefix.
        26 => nested(25),
        // ORO, client architecture.
        ORO => require(data.len().is_multiple_of(2)),
        61 => require(!data.is_empty() && data.len().is_multiple_of(2)),
        // Preference.
        7 => require(data.len() == 1),
        // Elapsed time, relay port.
        8 | 135 => require(data.len() == 2),
        RELAY_MESSAGE => validate_message(data, depth + 1),
        // Status code, client link-layer address.
        13 | CLIENT_LINK_LAYER => require(data.len() >= 2),
        // User class, boot file parameters.
        15 => require(!data.is_empty() && counted(data)),
        60 => require(counted(data)),
        // Vendor class.
        16 => require(data.len() > 4 && counted(&data[4..])),
        // Vendor options.
        17 => match data.get(4..) {
            Some(rest) => split(rest).map(drop),
            None => Err(fail("truncated option")),
        },
        // DNS servers, SNTP, DHCPv4-over-DHCPv6 servers.
        23 | 31 | 88 => require(data.len().is_multiple_of(16)),
        // Domain search list.
        24 => require(valid_labels(data)),
        // Information refresh time.
        32 => require(data.len() == 4),
        // Remote ID.
        37 => require(data.len() >= 4),
        FQDN => require(data.split_first().is_some_and(|(_, l)| valid_labels(l))),
        // NTP server suboptions.
        56 => {
            for (sub, value) in split(data)? {
                match sub {
                    1 | 2 => require(value.len() == 16)?,
                    3 => require(valid_labels(value))?,
                    _ => {}
                }
            }
            Ok(())
        }
        // Network interface identifier.
        62 => require(data.len() == 3),
        // DHCPv4 message.
        87 => require(crate::v4::parses(data)),
        // 4RD and its rules.
        97 => nested(0),
        98 => require(data.len() == 24),
        99 => require(data.len() == 4),
        _ => Ok(()),
    }
}

/// Items with a two byte length that fill the data.
fn counted(mut data: &[u8]) -> bool {
    while let [a, b, rest @ ..] = data {
        let Some(next) = rest.get(usize::from(u16::from_be_bytes([*a, *b]))..) else {
            return false;
        };
        data = next;
    }

    data.is_empty()
}

fn valid_duid(data: &[u8]) -> bool {
    let [a, b, rest @ ..] = data else {
        return false;
    };
    match u16::from_be_bytes([*a, *b]) {
        1 => rest.len() >= 6,
        2 => rest.len() >= 4,
        3 => rest.len() >= 2,
        4 => rest.len() == 16,
        _ => true,
    }
}

/// `rfc1035label.labelsFromBytes` accepts the data.
fn valid_labels(data: &[u8]) -> bool {
    let mut pos = 0;
    let mut back = None;
    while let Some(&length) = data.get(pos) {
        pos += 1;
        if length == 0 {
            if let Some(old) = back.take() {
                pos = old;
            }
        } else if length & 0xc0 == 0xc0 {
            let (None, Some(&low)) = (back, data.get(pos)) else {
                return false;
            };
            back = Some(pos + 1);
            pos = usize::from(length & 0x3f) << 8 | usize::from(low);
        } else {
            pos += usize::from(length);
            if pos > data.len() {
                return false;
            }
        }
    }

    true
}
