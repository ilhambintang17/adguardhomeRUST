//! DHCPv4 option strings and the implicit option table of `internal/dhcpd`.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use agh_base::duration::DayDuration;

/// Options by code. `None` in the explicit set deletes the option.
pub(crate) type Explicit = BTreeMap<u8, Option<Vec<u8>>>;

/// Parses one `code type value` string. Go logs and skips a bad one.
pub(crate) fn parse_option(text: &str) -> Option<(u8, Option<Vec<u8>>)> {
    // `strings.TrimSpace` and `strings.SplitN(s, " ", 3)`.
    let mut parts = text.trim().splitn(3, ' ');
    let code = parts.next()?;
    let kind = parts.next()?;
    let value = parts.next();
    if value.is_none() && kind != "del" {
        return None;
    }
    let code = u8::try_from(parse_uint(code, u64::from(u8::MAX))?).ok()?;
    let value = value.unwrap_or_default();
    let data = match kind {
        "del" => return Some((code, None)),
        "bool" => match value {
            "1" | "t" | "T" | "TRUE" | "true" | "True" => vec![1],
            "0" | "f" | "F" | "FALSE" | "false" | "False" => vec![0],
            _ => return None,
        },
        "dur" => {
            let nanos = DayDuration::parse(value).ok()?.0.nanoseconds();
            // `uint32(d / time.Second)` wraps negative durations.
            ((nanos / 1_000_000_000) as u32).to_be_bytes().to_vec()
        }
        "hex" => decode_hex(value)?,
        "ip" => parse_ipv4(value)?.octets().to_vec(),
        "ips" => {
            let mut data = Vec::new();
            for ip in value.split(',') {
                data.extend_from_slice(&parse_ipv4(ip)?.octets());
            }
            data
        }
        "text" => value.as_bytes().to_vec(),
        "u8" => vec![u8::try_from(parse_uint(value, u64::from(u8::MAX))?).ok()?],
        "u16" => u16::try_from(parse_uint(value, u64::from(u16::MAX))?)
            .ok()?
            .to_be_bytes()
            .to_vec(),
        _ => return None,
    };

    Some((code, Some(data)))
}

/// `strconv.ParseUint` in base 10: digits only, no sign.
fn parse_uint(text: &str, max: u64) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|v| *v <= max)
}

fn parse_ipv4(text: &str) -> Option<Ipv4Addr> {
    agh_base::netutil::parse_ipv4(text)
        .ok()
        .and_then(|ip| ip.unmap().as_4())
        .map(Ipv4Addr::from)
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|digits| u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok())
        .collect()
}

/// The defaults of RFC 2131 Appendix A that the original serves on request.
pub(crate) fn implicit(gateway: Ipv4Addr, mask: Ipv4Addr) -> BTreeMap<u8, Vec<u8>> {
    let mut options = BTreeMap::new();
    for code in [19, 20, 27, 29, 30, 34, 36] {
        options.insert(code, vec![0]);
    }
    for code in [31, 39] {
        options.insert(code, vec![1]);
    }
    options.insert(1, mask.octets().to_vec());
    options.insert(3, gateway.octets().to_vec());
    options.insert(22, 576_u16.to_be_bytes().to_vec());
    options.insert(23, vec![64]);
    options.insert(24, 600_u32.to_be_bytes().to_vec());
    options.insert(
        25,
        vec![
            0, 68, 1, 40, 1, 252, 3, 238, 5, 212, 7, 210, 17, 0, 31, 230, 69, 250,
        ],
    );
    options.insert(28, Ipv4Addr::BROADCAST.octets().to_vec());
    options.insert(32, Ipv4Addr::new(224, 0, 0, 2).octets().to_vec());
    options.insert(35, 60_u32.to_be_bytes().to_vec());
    options.insert(37, 60_u32.to_be_bytes().to_vec());
    options.insert(38, 7_200_u32.to_be_bytes().to_vec());

    options
}
