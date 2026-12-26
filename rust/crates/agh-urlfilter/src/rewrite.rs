//! DNS rewrite parsing and the exception equivalence used by urlfilter.

use std::collections::BTreeMap;

use agh_base::bytestring::{ByteString, lossy};
use agh_base::lower::{equal_fold, rune_to_upper};
use agh_base::netip::Addr;
use agh_base::netutil;
use agh_base::quote::quote;
use agh_base::strconv::parse_uint;
use agh_dnsmsg::{
    RCODE_SUCCESS, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_HTTPS, TYPE_MX, TYPE_PTR, TYPE_SRV,
    TYPE_SVCB, TYPE_TXT, string_to_rcode, string_to_type,
};

/// A parsed DNS rewrite. An empty rewrite selects all eligible rewrites when used
/// on an exception rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsRewrite {
    pub value: RewriteValue,
    pub new_cname: ByteString,
    pub rcode: u16,
    pub rr_type: u16,
}

/// The payload interpreted by the DNS filtering layer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RewriteValue {
    #[default]
    None,
    Address(Addr),
    Text(ByteString),
    Mx {
        exchange: ByteString,
        preference: u16,
    },
    Srv {
        target: ByteString,
        priority: u16,
        weight: u16,
        port: u16,
    },
    Svcb {
        params: Option<BTreeMap<ByteString, ByteString>>,
        target: ByteString,
        priority: u16,
    },
}

impl DnsRewrite {
    /// Parses the value of a `dnsrewrite` option.
    pub fn parse(value: &[u8]) -> Result<Self, String> {
        let mut fields = value.splitn(3, |&b| b == b';');
        let first = fields.next().unwrap_or_default();
        let Some(rr) = fields.next() else {
            return shorthand(first);
        };
        let Some(value) = fields.next() else {
            return Err("invalid dnsrewrite: expected zero or two delimiters".into());
        };

        let rcode = string_to_rcode(&upper(first))
            .ok_or_else(|| format!("unknown rcode: {}", quote(first)))?;
        let mut rewrite = Self {
            rcode,
            ..Self::default()
        };
        if rcode != RCODE_SUCCESS || (rr.is_empty() && value.is_empty()) {
            return Ok(rewrite);
        }

        rewrite.rr_type = rr_type(rr)?;
        rewrite.value = match rewrite.rr_type {
            TYPE_A => match Addr::try_parse(value) {
                Some(ip) if ip.is_4() => RewriteValue::Address(ip),
                _ => return Err(format!("{} is not a valid ipv4", quote(value))),
            },
            TYPE_AAAA => match Addr::try_parse(value) {
                Some(ip) if ip.is_6() => RewriteValue::Address(ip),
                Some(_) => return Err(format!("{} is an ipv4, not an ipv6", quote(value))),
                None => return Err(format!("{} is not a valid ipv6", quote(value))),
            },
            TYPE_CNAME => {
                hostname(value, "invalid cname host")?;
                rewrite.new_cname = ByteString::from(value);
                rewrite.rr_type = 0;

                RewriteValue::None
            }
            TYPE_MX => mx(value)?,
            TYPE_PTR => {
                hostname(
                    value.strip_suffix(b".").unwrap_or(value),
                    "invalid ptr host",
                )?;
                RewriteValue::Text(ByteString::from(agh_dnsmsg::fqdn(value)))
            }
            TYPE_TXT => RewriteValue::Text(ByteString::from(value)),
            TYPE_SRV => srv(value)?,
            TYPE_SVCB => svcb(value, "svcb")?,
            TYPE_HTTPS => svcb(value, "https")?,
            _ => RewriteValue::None,
        };

        Ok(rewrite)
    }

    pub(crate) fn excepts(&self, other: &Self, important: bool, other_important: bool) -> bool {
        if !important && other_important {
            return false;
        }
        if *self == Self::default() {
            return true;
        }
        if !self.new_cname.is_empty() {
            return self.new_cname == other.new_cname;
        }

        self.rcode == other.rcode
            && (self.rcode != RCODE_SUCCESS
                || (self.rr_type == other.rr_type && self.value.go_equal(&other.value)))
    }
}

impl RewriteValue {
    fn go_equal(&self, other: &Self) -> bool {
        // Go boxes these records separately, so exception comparison uses pointer identity.
        match self {
            Self::Mx { .. } | Self::Srv { .. } | Self::Svcb { .. } => std::ptr::eq(self, other),
            _ => self == other,
        }
    }
}

fn shorthand(value: &[u8]) -> Result<DnsRewrite, String> {
    let mut rewrite = DnsRewrite::default();
    if value.is_empty() {
        return Ok(rewrite);
    }
    if value.iter().all(u8::is_ascii_uppercase) {
        if matches!(value, b"NOERROR" | b"SERVFAIL" | b"NXDOMAIN" | b"REFUSED") {
            rewrite.rcode = string_to_rcode(value).unwrap_or_default();
            return Ok(rewrite);
        }

        return Err(format!("unknown keyword: {}", quote(value)));
    }
    if let Some(ip) = Addr::try_parse(value) {
        rewrite.rr_type = if ip.is_4() { TYPE_A } else { TYPE_AAAA };
        rewrite.value = RewriteValue::Address(ip);
        return Ok(rewrite);
    }

    netutil::validate_hostname(value)
        .map_err(|err| format!("invalid shorthand hostname {}: {err}", quote(value)))?;
    rewrite.new_cname = ByteString::from(value);
    Ok(rewrite)
}

pub(crate) fn rr_type(value: &[u8]) -> Result<u16, String> {
    if equal_fold(value, b"none") || equal_fold(value, b"reserved") {
        return Err("dns rr type is none or reserved".into());
    }

    string_to_type(&upper(value)).ok_or_else(|| format!("dns rr type {} is invalid", quote(value)))
}

fn upper(value: &[u8]) -> Vec<u8> {
    if value.is_ascii() {
        return value.to_ascii_uppercase();
    }

    lossy(value)
        .chars()
        .map(rune_to_upper)
        .collect::<String>()
        .into_bytes()
}

fn hostname(value: &[u8], context: &str) -> Result<(), String> {
    netutil::validate_hostname(value).map_err(|err| format!("{context}: {err}"))
}

fn uint16(value: &[u8], context: &str) -> Result<u16, String> {
    parse_uint(value, 10, 16)
        .map(|n| n as u16)
        .map_err(|err| format!("{context}: {err}"))
}

fn mx(value: &[u8]) -> Result<RewriteValue, String> {
    let mut fields = value.splitn(2, |&b| b == b' ');
    let preference = fields.next().unwrap_or_default();
    let exchange = fields
        .next()
        .ok_or_else(|| format!("invalid mx: {}", quote(value)))?;
    let preference = uint16(preference, "invalid mx preference")?;
    hostname(exchange, "invalid mx exchange")?;

    Ok(RewriteValue::Mx {
        exchange: ByteString::from(exchange),
        preference,
    })
}

fn srv(value: &[u8]) -> Result<RewriteValue, String> {
    let mut fields = value.split(|&b| b == b' ');
    let (Some(priority), Some(weight), Some(port), Some(target)) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(format!("invalid srv {}: need four fields", quote(value)));
    };
    let priority = uint16(priority, "invalid srv priority")?;
    let weight = uint16(weight, "invalid srv weight")?;
    let port = uint16(port, "invalid srv port")?;
    if target != b"." {
        hostname(target, "invalid srv target")?;
    }

    Ok(RewriteValue::Srv {
        target: ByteString::from(target),
        priority,
        weight,
        port,
    })
}

fn svcb(value: &[u8], name: &str) -> Result<RewriteValue, String> {
    let mut fields = value.split(|&b| b == b' ');
    let priority = fields.next().unwrap_or_default();
    let target = fields
        .next()
        .ok_or_else(|| format!("invalid {name} {}: need at least two fields", quote(value)))?;
    let priority = uint16(priority, &format!("invalid {name} priority"))?;
    if target != b"." {
        hostname(target, &format!("invalid {name} target"))?;
    }

    let mut params = BTreeMap::new();
    for (i, pair) in fields.enumerate() {
        let mut kv = pair.split(|&b| b == b'=');
        let key = kv.next().unwrap_or_default();
        let val = kv.next();
        let extra = kv.count();
        if let Some(val) = val.filter(|_| extra == 0) {
            params.insert(ByteString::from(key), ByteString::from(val));
        } else {
            let count = if val.is_some() { 2 + extra } else { 1 };
            return Err(format!(
                "invalid {name} param at index {i}: got {count} fields"
            ));
        }
    }

    Ok(RewriteValue::Svcb {
        target: ByteString::from(target),
        priority,
        params: (!params.is_empty()).then_some(params),
    })
}
