//! `logEntry`, `filtering.Result`, and the line that `querylog.json` holds.

use std::collections::BTreeMap;
use std::net::IpAddr;

use agh_base::netip::Addr;
use agh_base::netutil;
use agh_json::encode::{self, Object};
use agh_json::{Base64, Decoder, Encode, Error as JsonError, Reader, Time, Token};
pub use agh_urlfilter::RewriteValue;

/// The names of `filtering.Reason` values, by number.
pub const REASON_NAMES: [&str; 12] = [
    "NotFilteredNotFound",
    "NotFilteredWhiteList",
    "NotFilteredError",
    "FilteredBlackList",
    "FilteredSafeBrowsing",
    "FilteredParental",
    "FilteredInvalid",
    "FilteredSafeSearch",
    "FilteredBlockedService",
    "Rewrite",
    "RewriteEtcHosts",
    "RewriteRule",
];

/// `Reason.String`; unknown numbers have no name.
pub fn reason_name(reason: u8) -> &'static str {
    REASON_NAMES.get(usize::from(reason)).copied().unwrap_or("")
}

/// `filtering.ResultRule`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResultRule {
    pub text: String,
    pub ip: Option<Addr>,
    pub filter_list_id: i64,
}

/// `filtering.DNSRewriteResult`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsRewriteResult {
    pub rcode: u16,
    pub response: Option<BTreeMap<u16, Vec<RewriteValue>>>,
}

/// `filtering.Result`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterResult {
    pub dns_rewrite: Option<DnsRewriteResult>,
    pub canon_name: String,
    pub service_name: String,
    pub ip_list: Vec<Addr>,
    pub rules: Vec<ResultRule>,
    pub reason: u8,
    pub is_filtered: bool,
}

/// `logEntry`.  Entries read from a file keep only the members of `Result`
/// that are shown or searched.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogEntry {
    pub time: Time,
    pub qhost: String,
    pub qtype: String,
    pub qclass: String,
    pub req_ecs: String,
    pub client_id: String,
    pub client_proto: String,
    pub upstream: String,
    /// The packed response.
    pub answer: Vec<u8>,
    /// The packed response of the upstream, if filtering changed it.
    pub orig_answer: Vec<u8>,
    pub ip: Option<IpAddr>,
    pub result: FilterResult,
    /// Nanoseconds.
    pub elapsed: i64,
    pub cached: bool,
    pub authenticated_data: bool,
}

/// The text of `net.IP.String`, `<nil>` without an address.
pub(crate) fn ip_text(ip: Option<IpAddr>) -> String {
    ip.map_or_else(|| "<nil>".to_owned(), |ip| ip.to_canonical().to_string())
}

impl LogEntry {
    /// The line that `json.Encoder` writes, with the newline.
    pub fn to_line(&self) -> Result<Vec<u8>, JsonError> {
        let mut out = Vec::with_capacity(256);
        let mut o = Object::new(&mut out);
        o.member("T", &self.time)?;
        o.member("QH", &self.qhost)?;
        o.member("QT", &self.qtype)?;
        o.member("QC", &self.qclass)?;
        if !self.req_ecs.is_empty() {
            o.member("ECS", &self.req_ecs)?;
        }
        if !self.client_id.is_empty() {
            o.member("CID", &self.client_id)?;
        }
        o.member("CP", &self.client_proto)?;
        if !self.upstream.is_empty() {
            o.member("Upstream", &self.upstream)?;
        }
        if !self.answer.is_empty() {
            o.member("Answer", &Base64(&self.answer))?;
        }
        if !self.orig_answer.is_empty() {
            o.member("OrigAnswer", &Base64(&self.orig_answer))?;
        }
        let ip = self
            .ip
            .map(|ip| ip.to_canonical().to_string())
            .unwrap_or_default();
        o.member("IP", &ip)?;
        o.member("Result", &ResultJson(&self.result))?;
        o.member("Elapsed", &self.elapsed)?;
        if self.cached {
            o.member("Cached", &true)?;
        }
        if self.authenticated_data {
            o.member("AD", &true)?;
        }
        o.end();
        out.push(b'\n');

        Ok(out)
    }

    /// `decodeLogEntry`: it reads tokens and stops at the first it cannot use.
    /// The error is the case where Go panics.
    pub fn decode(line: &[u8]) -> Result<Self, DecodePanic> {
        let mut dec = Decoder::new(line);
        let mut ent = Self::default();
        while ent.decode_member(&mut dec)? {}

        Ok(ent)
    }

    fn decode_member(&mut self, dec: &mut Dec<'_>) -> Result<bool, DecodePanic> {
        let key = match next(dec) {
            Some(Tok::String(s)) => s,
            Some(Tok::Delim(_)) => return Ok(true),
            _ => return Ok(false),
        };
        if key == "Result" {
            self.decode_result(dec)?;
            return Ok(true);
        }
        if !matches!(
            key.as_str(),
            "CID"
                | "IP"
                | "T"
                | "QH"
                | "QT"
                | "QC"
                | "CP"
                | "Answer"
                | "OrigAnswer"
                | "ECS"
                | "Cached"
                | "AD"
                | "Upstream"
                | "Elapsed"
        ) {
            return Ok(true);
        }
        let Some(value) = next(dec) else {
            return Ok(false);
        };

        Ok(self.set_member(&key, value))
    }

    /// Returns false where the Go handler returns an error.
    fn set_member(&mut self, key: &str, value: Tok) -> bool {
        match (key, value) {
            ("CID", Tok::String(v)) => self.client_id = v,
            ("IP", Tok::String(v)) => {
                if self.ip.is_none() {
                    self.ip = netutil::parse_net_ip(&v)
                        .and_then(|a| a.to_string().parse::<IpAddr>().ok())
                        .map(|ip| ip.to_canonical());
                }
            }
            ("T", Tok::String(v)) => match Time::parse_rfc3339(v.as_bytes()) {
                Ok(t) => self.time = t,
                Err(_) => {
                    self.time = Time::default();
                    return false;
                }
            },
            ("QH", Tok::String(v)) => self.qhost = v,
            ("QT", Tok::String(v)) => self.qtype = v,
            ("QC", Tok::String(v)) => self.qclass = v,
            ("CP", Tok::String(v)) => {
                if matches!(v.as_str(), "" | "doh" | "doq" | "dot" | "dnscrypt") {
                    self.client_proto = v;
                } else {
                    self.client_proto.clear();
                    return false;
                }
            }
            ("Answer", Tok::String(v)) => {
                let (data, ok) = decode_base64(v.as_bytes());
                self.answer = data;
                return ok;
            }
            ("OrigAnswer", Tok::String(v)) => {
                let (data, ok) = decode_base64(v.as_bytes());
                self.orig_answer = data;
                return ok;
            }
            ("ECS", Tok::String(v)) => self.req_ecs = v,
            ("Cached", Tok::Bool(v)) => self.cached = v,
            ("AD", Tok::Bool(v)) => self.authenticated_data = v,
            ("Upstream", Tok::String(v)) => self.upstream = v,
            ("Elapsed", Tok::Number(v)) => match v.parse() {
                Ok(n) => self.elapsed = n,
                Err(_) => return false,
            },
            _ => {}
        }

        true
    }

    fn decode_result(&mut self, dec: &mut Dec<'_>) -> Result<(), DecodePanic> {
        loop {
            let key = match key_token(dec) {
                Key::Name(k) => k,
                Key::Skip => continue,
                Key::Stop => return Ok(()),
            };
            match key.as_str() {
                "ReverseHosts" | "IPList" => skip_strings(dec),
                "Rules" => self.decode_rules(dec)?,
                "DNSRewriteResult" => decode_rewrite(dec),
                "IsFiltered" | "Rule" | "FilterID" | "Reason" | "ServiceName" | "CanonName" => {
                    let Some(value) = next(dec) else {
                        return Ok(());
                    };
                    if !self.set_result(&key, value) {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
    }

    fn set_result(&mut self, key: &str, value: Tok) -> bool {
        let res = &mut self.result;
        match (key, value) {
            ("IsFiltered", Tok::Bool(v)) => res.is_filtered = v,
            ("Rule", Tok::String(v)) => last_rule(&mut res.rules).text = v,
            ("FilterID", Tok::Number(v)) => match v.parse() {
                Ok(n) => last_rule(&mut res.rules).filter_list_id = n,
                Err(_) => return false,
            },
            ("Reason", Tok::Number(v)) => match v.parse::<i64>() {
                // Go cuts the number to a byte.
                Ok(n) => res.reason = n as u8,
                Err(_) => return false,
            },
            ("ServiceName", Tok::String(v)) => res.service_name = v,
            ("CanonName", Tok::String(v)) => res.canon_name = v,
            _ => {}
        }

        true
    }

    /// `decodeResultRules` and `decodeResultRuleToken`.
    fn decode_rules(&mut self, dec: &mut Dec<'_>) -> Result<(), DecodePanic> {
        if !matches!(next(dec), Some(Tok::Delim(_))) {
            return Ok(());
        }
        let rules = &mut self.result.rules;
        let mut i = 0;
        loop {
            let key = match next(dec) {
                Some(Tok::Delim('}')) => {
                    i += 1;
                    continue;
                }
                Some(Tok::Delim(']')) => return Ok(()),
                Some(Tok::Delim(_)) => continue,
                Some(Tok::String(k)) => k,
                _ => return Ok(()),
            };
            if !matches!(key.as_str(), "FilterListID" | "IP" | "Text") {
                continue;
            }
            let Some(value) = next(dec) else {
                continue;
            };
            if rules.len() < i + 1 {
                rules.push(ResultRule::default());
            }
            match (key.as_str(), value) {
                ("FilterListID", Tok::Number(v)) => {
                    rules.get_mut(i).ok_or(DecodePanic)?.filter_list_id = go_int64(&v);
                }
                ("IP", Tok::String(v)) => {
                    if let Some(ip) = Addr::try_parse(&v) {
                        rules.get_mut(i).ok_or(DecodePanic)?.ip = Some(ip);
                    }
                }
                ("Text", Tok::String(v)) => rules.get_mut(i).ok_or(DecodePanic)?.text = v,
                _ => {}
            }
        }
    }
}

/// A line on which Go panics with an index out of range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodePanic;

fn last_rule(rules: &mut Vec<ResultRule>) -> &mut ResultRule {
    if rules.is_empty() {
        rules.push(ResultRule::default());
    }
    let last = rules.len() - 1;

    &mut rules[last]
}

/// `json.Number.Int64` when the error is ignored.
fn go_int64(s: &str) -> i64 {
    match s.parse::<i64>() {
        Ok(n) => n,
        Err(_) if s.bytes().all(|b| b.is_ascii_digit() || b == b'-') => {
            if s.starts_with('-') {
                i64::MIN
            } else {
                i64::MAX
            }
        }
        Err(_) => 0,
    }
}

type Dec<'a> = Decoder<&'a [u8]>;

enum Tok {
    Bool(bool),
    Number(String),
    String(String),
    Delim(char),
    Null,
}

/// The next token, or `None` at the end and after an error.
fn next(dec: &mut Dec<'_>) -> Option<Tok> {
    Some(match dec.token().ok()? {
        Token::Null => Tok::Null,
        Token::Bool(b) => Tok::Bool(b),
        Token::Number(n) => Tok::Number(n.to_owned()),
        Token::String(s) => Tok::String(s.into_owned()),
        Token::Delim(d) => Tok::Delim(d),
    })
}

enum Key {
    Name(String),
    Skip,
    Stop,
}

/// `parseKeyToken`.
fn key_token(dec: &mut Dec<'_>) -> Key {
    match next(dec) {
        Some(Tok::String(s)) if s.is_empty() => Key::Skip,
        Some(Tok::String(s)) => Key::Name(s),
        Some(Tok::Delim('}')) => Key::Stop,
        Some(Tok::Delim(_)) => Key::Skip,
        _ => Key::Stop,
    }
}

/// The token walk of `ReverseHosts` and `IPList`.  Their values are not shown.
fn skip_strings(dec: &mut Dec<'_>) {
    loop {
        match next(dec) {
            None | Some(Tok::Delim(']' | '{' | '}')) => return,
            _ => {}
        }
    }
}

/// A value that is read and dropped.
#[derive(Default)]
struct Skipped;

impl agh_json::GoType for Skipped {
    fn write_type(out: &mut String) {
        out.push_str("interface {}");
    }
}

impl agh_json::Decode for Skipped {
    fn decode(&mut self, r: &mut Reader<'_>) {
        r.raw();
    }
}

fn decode_rewrite(dec: &mut Dec<'_>) {
    loop {
        let key = match key_token(dec) {
            Key::Name(k) => k,
            Key::Skip => continue,
            Key::Stop => return,
        };
        match key.as_str() {
            "RCode" => {
                if next(dec).is_none() {
                    return;
                }
            }
            // An error stays in the decoder and ends the line.
            "Response" => _ = dec.decode(&mut Skipped),
            _ => {}
        }
    }
}

/// `base64.StdEncoding.DecodeString`: the bytes before an error stay.
fn decode_base64(src: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(src.len() / 4 * 3);
    let mut bytes = src.iter().copied().filter(|&b| b != b'\r' && b != b'\n');
    loop {
        let mut quad = [0u8; 4];
        let mut len = 0;
        let mut ok = true;
        let mut end = false;
        while len < 4 {
            let Some(b) = bytes.next() else {
                return (out, len == 0);
            };
            let value = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                b'=' => {
                    if len < 2 || (len == 2 && bytes.next() != Some(b'=')) {
                        return (out, false);
                    }
                    ok = bytes.next().is_none();
                    end = true;
                    break;
                }
                _ => return (out, false),
            };
            quad[len] = value;
            len += 1;
        }
        let bits = quad.iter().fold(0u32, |n, &q| n << 6 | u32::from(q));
        out.extend_from_slice(&bits.to_be_bytes()[1..len.max(1)]);
        if end || !ok {
            return (out, ok);
        }
    }
}

struct ResultJson<'a>(&'a FilterResult);

impl Encode for ResultJson<'_> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        let r = self.0;
        let mut o = Object::new(out);
        if let Some(rewrite) = &r.dns_rewrite {
            o.member("DNSRewriteResult", &RewriteJson(rewrite))?;
        }
        if !r.canon_name.is_empty() {
            o.member("CanonName", &r.canon_name)?;
        }
        if !r.service_name.is_empty() {
            o.member("ServiceName", &r.service_name)?;
        }
        if !r.ip_list.is_empty() {
            let list: Vec<String> = r.ip_list.iter().map(ToString::to_string).collect();
            o.member("IPList", &list)?;
        }
        if !r.rules.is_empty() {
            let rules: Vec<RuleJson<'_>> = r.rules.iter().map(RuleJson).collect();
            o.member("Rules", &rules)?;
        }
        if r.reason != 0 {
            o.member("Reason", &r.reason)?;
        }
        if r.is_filtered {
            o.member("IsFiltered", &true)?;
        }
        o.end();

        Ok(())
    }
}

struct RuleJson<'a>(&'a ResultRule);

impl Encode for RuleJson<'_> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        let r = self.0;
        let mut o = Object::new(out);
        if !r.text.is_empty() {
            o.member("Text", &r.text)?;
        }
        if let Some(ip) = &r.ip {
            o.member("IP", &ip.to_string())?;
        }
        if r.filter_list_id != 0 {
            o.member("FilterListID", &r.filter_list_id)?;
        }
        o.end();

        Ok(())
    }
}

struct RewriteJson<'a>(&'a DnsRewriteResult);

impl Encode for RewriteJson<'_> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        let mut o = Object::new(out);
        if let Some(response) = self.0.response.as_ref().filter(|r| !r.is_empty()) {
            // Go sorts the keys as text.
            let by_name: BTreeMap<String, Vec<ValueJson<'_>>> = response
                .iter()
                .map(|(t, v)| (t.to_string(), v.iter().map(ValueJson).collect()))
                .collect();
            o.member("Response", &by_name)?;
        }
        if self.0.rcode != 0 {
            o.member("RCode", &self.0.rcode)?;
        }
        o.end();

        Ok(())
    }
}

struct ValueJson<'a>(&'a RewriteValue);

impl Encode for ValueJson<'_> {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), JsonError> {
        match self.0 {
            RewriteValue::None => out.extend_from_slice(b"null"),
            RewriteValue::Address(ip) => encode::string(out, &ip.to_string()),
            RewriteValue::Text(t) => encode::byte_string(out, t.as_bytes()),
            RewriteValue::Mx {
                exchange,
                preference,
            } => {
                let mut o = Object::new(out);
                o.member("Exchange", exchange)?;
                o.member("Preference", preference)?;
                o.end();
            }
            RewriteValue::Srv {
                target,
                priority,
                weight,
                port,
            } => {
                let mut o = Object::new(out);
                o.member("Target", target)?;
                o.member("Priority", priority)?;
                o.member("Weight", weight)?;
                o.member("Port", port)?;
                o.end();
            }
            RewriteValue::Svcb {
                params,
                target,
                priority,
            } => {
                let params = params.as_ref().map(|p| {
                    p.iter()
                        .map(|(k, v)| (agh_base::bytestring::lossy(k.as_bytes()).into_owned(), v))
                        .collect::<BTreeMap<_, _>>()
                });
                let mut o = Object::new(out);
                o.member("Params", &params)?;
                o.member("Target", target)?;
                o.member("Priority", priority)?;
                o.end();
            }
        }

        Ok(())
    }
}
