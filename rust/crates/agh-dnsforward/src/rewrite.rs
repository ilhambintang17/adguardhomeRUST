//! `$dnsrewrite` responses: `dnsrewrite.go` and `svcbmsg.go`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use agh_base::netip::Addr;
use agh_dnsmsg::{
    Msg, RCODE_SUCCESS, RData, Record, SVCB_ALPN, SVCB_ECHCONFIG, SVCB_IPV4HINT, SVCB_IPV6HINT,
    SVCB_MANDATORY, SVCB_NO_DEFAULT_ALPN, SVCB_PORT, Svcb, SvcbParam, TYPE_A, TYPE_AAAA,
    TYPE_HTTPS, TYPE_MX, TYPE_PTR, TYPE_SRV, TYPE_SVCB, TYPE_TXT, fqdn, type_to_string,
};

use crate::deps::{FilterResult, RewriteValue};
use crate::msg::{Messages, reply_compressed};

/// `filterDNSRewrite`: the response for the rewrite of `res`.
pub fn rewrite_response(msgs: &Messages, req: &Msg, res: &FilterResult) -> Result<Msg, String> {
    let mut resp = reply_compressed(req);
    let rewrite = res
        .dns_rewrite
        .as_ref()
        .ok_or("no dns rewrite rule content")?;
    resp.rcode = rewrite.rcode;
    if resp.rcode != RCODE_SUCCESS {
        return Ok(resp);
    }
    let response = rewrite
        .response
        .as_ref()
        .ok_or("no dns rewrite rule responses")?;
    let qtype = req.question.first().map_or(0, |q| q.qtype);
    for (i, value) in response.get(&qtype).into_iter().flatten().enumerate() {
        let record = record(msgs, req, qtype, value)
            .map_err(|err| format!("dns rewrite response for {}[{i}]: {err}", type_name(qtype)))?;
        resp.answer.extend(record);
    }

    Ok(resp)
}

fn type_name(t: u16) -> String {
    type_to_string(t).map_or_else(|| format!("TYPE{t}"), |s| s.to_string())
}

fn go_type(value: &RewriteValue) -> &'static str {
    match value {
        RewriteValue::None => "<nil>",
        RewriteValue::Address(_) => "netip.Addr",
        RewriteValue::Text(_) => "string",
        RewriteValue::Mx { .. } => "*rules.DNSMX",
        RewriteValue::Srv { .. } => "*rules.DNSSRV",
        RewriteValue::Svcb { .. } => "*rules.DNSSVCB",
    }
}

fn ip_addr(addr: &Addr) -> Option<IpAddr> {
    std::str::from_utf8(&addr.to_text())
        .ok()
        .and_then(|s| s.split('%').next())
        .and_then(|s| s.parse().ok())
}

/// The record for one value; `None` for a type without records.
fn record(
    msgs: &Messages,
    req: &Msg,
    qtype: u16,
    value: &RewriteValue,
) -> Result<Option<Record>, String> {
    let want = match qtype {
        TYPE_A | TYPE_AAAA => "netip.Addr",
        TYPE_PTR | TYPE_TXT => "string",
        TYPE_MX => "*rules.DNSMX",
        TYPE_HTTPS | TYPE_SVCB => "*rules.DNSSVCB",
        TYPE_SRV => "*rules.DNSSRV",
        _ => return Ok(None),
    };
    let data = match (qtype, value) {
        (TYPE_A, RewriteValue::Address(ip)) => match ip_addr(ip) {
            Some(IpAddr::V4(ip)) => RData::A(Some(ip)),
            _ => return Ok(None),
        },
        (TYPE_AAAA, RewriteValue::Address(ip)) => match ip_addr(ip) {
            Some(IpAddr::V4(ip)) => RData::Aaaa(Some(ip.to_ipv6_mapped())),
            Some(IpAddr::V6(ip)) => RData::Aaaa(Some(ip)),
            None => return Ok(None),
        },
        (TYPE_PTR, RewriteValue::Text(s)) => RData::Ptr(fqdn(&s[..])),
        (TYPE_TXT, RewriteValue::Text(s)) => RData::Txt(vec![s.to_vec()]),
        (
            TYPE_MX,
            RewriteValue::Mx {
                exchange,
                preference,
            },
        ) => RData::Mx {
            preference: *preference,
            mx: fqdn(&exchange[..]),
        },
        (
            TYPE_SRV,
            RewriteValue::Srv {
                target,
                priority,
                weight,
                port,
            },
        ) => RData::Srv {
            priority: *priority,
            weight: *weight,
            port: *port,
            target: fqdn(&target[..]),
        },
        (
            TYPE_HTTPS | TYPE_SVCB,
            RewriteValue::Svcb {
                params,
                target,
                priority,
            },
        ) => {
            let mut values: Vec<_> = params
                .iter()
                .flatten()
                .filter_map(|(k, v)| svcb_param(&k[..], &v[..]))
                .collect();
            values.sort_by_key(SvcbParam::key);
            RData::Svcb(Box::new(Svcb {
                priority: *priority,
                target: fqdn(&target[..]),
                value: values,
            }))
        }
        _ => {
            return Err(format!(
                "value for rr type {} has type {}, not {want}",
                type_name(qtype),
                go_type(value)
            ));
        }
    };

    Ok(Some(msgs.record(req, qtype, data)))
}

/// One SVCB parameter; unknown keys and unreadable values are left out.
pub(crate) fn svcb_param(key: &[u8], value: &[u8]) -> Option<SvcbParam> {
    Some(match key {
        b"alpn" => SvcbParam::Alpn(vec![value.to_vec()]),
        b"ech" => SvcbParam::EchConfig(base64_raw(value)?),
        b"ipv4hint" => SvcbParam::Ipv4Hint(vec![hint_v4(value)?]),
        b"ipv6hint" => SvcbParam::Ipv6Hint(vec![hint_v6(value)?]),
        b"mandatory" => SvcbParam::Mandatory(vec![mandatory_key(value)?]),
        b"no-default-alpn" => SvcbParam::NoDefaultAlpn,
        b"port" => {
            // `strconv.ParseUint` takes digits only.
            if !value.iter().all(u8::is_ascii_digit) {
                return None;
            }
            SvcbParam::Port(std::str::from_utf8(value).ok()?.parse().ok()?)
        }
        b"dohpath" => SvcbParam::DohPath(value.to_vec()),
        _ => return None,
    })
}

fn mandatory_key(value: &[u8]) -> Option<u16> {
    Some(match value {
        b"alpn" => SVCB_ALPN,
        b"ech" => SVCB_ECHCONFIG,
        b"ipv4hint" => SVCB_IPV4HINT,
        b"ipv6hint" => SVCB_IPV6HINT,
        b"mandatory" => SVCB_MANDATORY,
        b"no-default-alpn" => SVCB_NO_DEFAULT_ALPN,
        b"port" => SVCB_PORT,
        _ => return None,
    })
}

fn parse_ip(value: &[u8]) -> Option<IpAddr> {
    std::str::from_utf8(value).ok()?.parse().ok()
}

fn hint_v4(value: &[u8]) -> Option<Ipv4Addr> {
    match parse_ip(value)?.to_canonical() {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    }
}

/// Go also accepts an IPv4 address here and then fails to pack the whole
/// message; such a hint is left out instead.
fn hint_v6(value: &[u8]) -> Option<Ipv6Addr> {
    match parse_ip(value)?.to_canonical() {
        IpAddr::V6(ip) => Some(ip),
        IpAddr::V4(_) => None,
    }
}

/// `base64.RawStdEncoding.DecodeString`: no padding, line breaks ignored.
fn base64_raw(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits, mut count) = (0_u32, 0_u32, 0_usize);
    for &c in text {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'\r' | b'\n' => continue,
            _ => return None,
        };
        acc = (acc << 6 | u32::from(v)) & 0x00ff_ffff;
        bits += 6;
        count += 1;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }

    (count % 4 != 1).then_some(out)
}
