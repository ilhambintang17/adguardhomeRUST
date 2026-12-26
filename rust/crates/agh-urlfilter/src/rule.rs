use std::borrow::Cow;
use std::sync::OnceLock;

use agh_base::bytestring::ByteString;
use agh_base::lower::to_lower_bytes;
use agh_base::netip::{Addr, Prefix};
use agh_base::netutil::{self, is_subdomain};
use agh_base::quote::quote;
use agh_base::strconv::parse_uint;
use regex::Regex;

use crate::DnsRequest;
use crate::pattern::{self, HostUrl};
use crate::regexp::compile_regexp;
use crate::rewrite::{DnsRewrite, rr_type};
use crate::suffix::public_suffix;

const THIRD_PARTY: u32 = 1;
const MATCH_CASE: u32 = 1 << 1;
pub(crate) const IMPORTANT: u32 = 1 << 2;
pub(crate) const BADFILTER: u32 = 1 << 3;
const ELEMHIDE: u32 = 1 << 4;
const GENERICHIDE: u32 = 1 << 5;
const GENERICBLOCK: u32 = 1 << 6;
const JSINJECT: u32 = 1 << 7;
const URLBLOCK: u32 = 1 << 8;
const CONTENT: u32 = 1 << 9;
const EXTENSION: u32 = 1 << 10;
pub(crate) const STEALTH: u32 = 1 << 11;
const EMPTY: u32 = 1 << 12;
const MP4: u32 = 1 << 13;
const POPUP: u32 = 1 << 14;
pub(crate) const CSP: u32 = 1 << 15;
pub(crate) const REPLACE: u32 = 1 << 16;
pub(crate) const COOKIE: u32 = 1 << 17;
pub(crate) const REDIRECT: u32 = 1 << 18;
const DOCUMENT_OPTIONS: u32 =
    ELEMHIDE | GENERICHIDE | GENERICBLOCK | JSINJECT | URLBLOCK | CONTENT | EXTENSION;
const ALLOW_ONLY: u32 = DOCUMENT_OPTIONS | STEALTH;
const BLOCK_ONLY: u32 = EMPTY | MP4 | POPUP;
const DOCUMENT: u16 = 1;

pub(crate) fn is_ignored(line: &[u8]) -> bool {
    const MARKERS: &[&[u8]] = &[
        b"#@$?#", b"#@?#", b"#$?#", b"#@$#", b"#@%#", b"#@#", b"#?#", b"#$#", b"#%#", b"##",
        b"$@$", b"$$",
    ];

    if line.is_empty() || matches!(line[0], b'!' | b'#') {
        return true;
    }

    // Match Go's findCosmeticRuleMarker: inspect only the first '#' and first '$',
    // and treat a marker preceded by an ASCII space as a hosts comment, not cosmetic.
    for first in *b"#$" {
        if let Some(i) = line.iter().position(|&b| b == first)
            && (i == 0 || line[i - 1] != b' ')
            && MARKERS.iter().any(|marker| line[i..].starts_with(marker))
        {
            return true;
        }
    }

    false
}

/// A DNS network rule parsed independently of a filter list or engine.
#[derive(Debug)]
pub struct NetworkRule {
    text: ByteString,
    list_id: u64,
    spec: NetworkSpec,
    regexp: OnceLock<Option<Regex>>,
}

impl NetworkRule {
    /// Parses a network rule with the error text of the Go rule parser.
    pub fn parse(text: &[u8], list_id: u64) -> Result<Self, String> {
        Ok(Self {
            text: ByteString::from(text),
            list_id,
            spec: NetworkSpec::parse(text)?,
            regexp: OnceLock::new(),
        })
    }

    pub fn text(&self) -> &[u8] {
        &self.text
    }

    pub fn list_id(&self) -> u64 {
        self.list_id
    }

    pub fn is_allow(&self) -> bool {
        self.spec.allow
    }

    pub fn is_important(&self) -> bool {
        self.spec.enabled & IMPORTANT != 0
    }

    pub fn is_host_level(&self) -> bool {
        self.spec.is_host_level()
    }

    pub fn shortcut(&self) -> &[u8] {
        &self.spec.shortcut
    }

    pub fn rewrite(&self) -> Option<&DnsRewrite> {
        self.spec.rewrite.as_deref()
    }

    /// Matches against a DNS hostname request, including the rule's modifiers.
    pub fn matches(&self, request: &DnsRequest<'_>) -> bool {
        let url = HostUrl::new(request.hostname);
        self.spec.matches(request, &url, |target| {
            self.regexp
                .get_or_init(|| self.spec.compile_regexp())
                .as_ref()
                .is_some_and(|re| re.is_match(&agh_base::bytestring::lossy(target)))
        })
    }
}

#[derive(Debug, Default)]
pub(crate) struct NetworkSpec {
    pub(crate) pattern: ByteString,
    pub(crate) shortcut: ByteString,
    matches_nothing: bool,
    pub(crate) rewrite: Option<Box<DnsRewrite>>,
    pub(crate) limits: Option<Box<Limits>>,
    pub(crate) enabled: u32,
    pub(crate) disabled: u32,
    pub(crate) permits: u16,
    pub(crate) denies: u16,
    pub(crate) allow: bool,
}

impl NetworkSpec {
    pub(crate) fn parse(text: &[u8]) -> Result<Self, String> {
        if matches!(text, b"" | b"@@") {
            return Err(format!("rule {} is too short", quote(text)));
        }
        let (text, allow) = text
            .strip_prefix(b"@@")
            .map_or((text, false), |s| (s, true));
        let (original, options) = split_pattern(text);
        let mut rule = Self {
            allow,
            matches_nothing: original == b"^",
            ..Self::default()
        };
        for option in split_escaped(&options, b',') {
            let (name, value) = match option.iter().position(|&b| b == b'=') {
                Some(i) if i > 0 => (&option[..i], &option[i + 1..]),
                _ => (option.as_ref(), b"".as_slice()),
            };
            rule.option(name, value)?;
        }
        if rule.enabled & (DOCUMENT_OPTIONS | POPUP) != 0 {
            rule.permits = DOCUMENT;
        }

        let generic = matches!(original, b"" | b"||" | b"|" | b"*") || original.len() < 3;
        if generic && rule.limits.as_deref().is_none_or(Limits::is_empty) {
            return Err("the rule is too wide, add domain, denyallow, client, respgeo, or ctag restrictions or make it more specific".into());
        }

        let normalized = pattern::normalize(original);
        rule.shortcut = ByteString::from(pattern::shortcut(&normalized).into_owned());
        rule.pattern = ByteString::from(normalized.into_owned());

        Ok(rule)
    }

    fn option(&mut self, name: &[u8], value: &[u8]) -> Result<(), String> {
        let (negative, type_name) = restricted(name);
        if let Some(index) = [
            b"subdocument".as_slice(),
            b"script",
            b"stylesheet",
            b"object",
            b"image",
            b"xmlhttprequest",
            b"media",
            b"font",
            b"websocket",
            b"ping",
            b"other",
        ]
        .iter()
        .position(|&t| t == type_name)
        {
            let types = if negative {
                &mut self.denies
            } else {
                &mut self.permits
            };
            *types |= 1 << (index + 1);

            return Ok(());
        }

        match name {
            b"third-party" | b"~first-party" => self.set_flag(THIRD_PARTY, true),
            b"~third-party" | b"first-party" => self.set_flag(THIRD_PARTY, false),
            b"match-case" => self.set_flag(MATCH_CASE, true),
            b"~match-case" => self.set_flag(MATCH_CASE, false),
            b"important" => self.set_flag(IMPORTANT, true),
            b"badfilter" => self.set_flag(BADFILTER, true),
            b"elemhide" => self.set_flag(ELEMHIDE, true),
            b"generichide" => self.set_flag(GENERICHIDE, true),
            b"genericblock" => self.set_flag(GENERICBLOCK, true),
            b"jsinject" => self.set_flag(JSINJECT, true),
            b"urlblock" => self.set_flag(URLBLOCK, true),
            b"content" => self.set_flag(CONTENT, true),
            b"stealth" => self.set_flag(STEALTH, true),
            b"popup" => self.set_flag(POPUP, true),
            b"empty" => self.set_flag(EMPTY, true),
            b"mp4" => self.set_flag(MP4, true),
            b"extension" => self.set_flag(EXTENSION, true),
            b"~extension" => {
                self.enabled ^= EXTENSION;
                Ok(())
            }
            b"document" => {
                self.set_flag(ELEMHIDE, true)?;
                self.enabled |= JSINJECT | URLBLOCK | CONTENT | EXTENSION;
                Ok(())
            }
            b"dnstype" => {
                self.limits().rr_types = dns_types(value)?;
                Ok(())
            }
            b"dnsrewrite" => {
                self.rewrite = Some(Box::new(DnsRewrite::parse(value)?));
                Ok(())
            }
            b"domain" => {
                self.limits().domains = domains(value)?;
                Ok(())
            }
            b"denyallow" => {
                let doms = domains(value)?;
                if !doms.deny.is_empty() || doms.allow.is_empty() {
                    return Err(format!("invalid $denyallow value: {}", quote(value)));
                }
                self.limits().deny_allow = doms.allow;
                Ok(())
            }
            b"ctag" => {
                self.limits().tags = tags(value)?;
                Ok(())
            }
            b"client" => {
                self.limits().clients = clients(value)?;
                Ok(())
            }
            b"respgeo" => {
                let (asns, countries) = geoip(value)?;
                self.limits().asns = asns;
                self.limits().countries = countries;
                Ok(())
            }
            _ => Err(format!(
                "unknown filter modifier: {}={}",
                quote(name),
                quote(value)
            )),
        }
    }

    fn set_flag(&mut self, flag: u32, on: bool) -> Result<(), String> {
        if self.allow && flag & BLOCK_ONLY != 0 {
            return Err(format!(
                "modifier cannot be used in whitelist rules: {flag}"
            ));
        }
        if !self.allow && flag & ALLOW_ONLY != 0 {
            return Err(format!(
                "modifier cannot be used in blacklist rules: {flag}"
            ));
        }
        if on {
            self.enabled |= flag;
        } else {
            self.disabled |= flag;
        }

        Ok(())
    }

    fn limits(&mut self) -> &mut Limits {
        self.limits.get_or_insert_with(Box::default)
    }

    pub(crate) fn is_host_level(&self) -> bool {
        (self.permits == 0 || self.denies == 0)
            && self.disabled == 0
            && self.enabled & !(IMPORTANT | BADFILTER) == 0
            && self
                .limits
                .as_deref()
                .is_none_or(|limits| limits.domains.is_empty())
    }

    pub(crate) fn specs(&self) -> u32 {
        self.enabled.count_ones()
            + self.disabled.count_ones()
            + self.permits.count_ones()
            + self.denies.count_ones()
            + self.limits.as_deref().map_or(0, Limits::specs)
    }

    pub(crate) fn compile_regexp(&self) -> Option<Regex> {
        compile_regexp(
            &self.pattern[1..self.pattern.len() - 1],
            self.enabled & MATCH_CASE != 0,
        )
    }

    pub(crate) fn matches(
        &self,
        request: &DnsRequest<'_>,
        url: &HostUrl<'_>,
        regexp: impl FnOnce(&[u8]) -> bool,
    ) -> bool {
        if self.matches_nothing
            || self.enabled & THIRD_PARTY != 0
            || (self.permits != 0 && self.permits & DOCUMENT == 0)
            || self.denies & DOCUMENT != 0
            || !pattern::contains(url.bytes(), &self.shortcut)
            || self
                .limits
                .as_deref()
                .is_some_and(|limits| !limits.matches(request))
        {
            return false;
        }
        if pattern::is_regex(&self.pattern) {
            if self.pattern.as_bytes() == b"/.*/" {
                return true;
            }
            return regexp(pattern::target(&self.pattern, url));
        }

        pattern::matches_plain(&self.pattern, url, self.enabled & MATCH_CASE != 0)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Restrictions<T> {
    allow: Vec<T>,
    deny: Vec<T>,
}

impl<T> Default for Restrictions<T> {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }
}

impl<T> Restrictions<T> {
    fn push(&mut self, deny: bool, value: T) {
        if deny {
            self.deny.push(value);
        } else {
            self.allow.push(value);
        }
    }

    fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    fn allows(&self, mut matches: impl FnMut(&T) -> bool) -> bool {
        !self.deny.iter().any(&mut matches)
            && (self.allow.is_empty() || self.allow.iter().any(matches))
    }
}

impl<T: Ord> Restrictions<T> {
    fn dedup(&mut self) {
        self.allow.sort_unstable();
        self.allow.dedup();
        self.deny.sort_unstable();
        self.deny.dedup();
    }
}

#[derive(Debug, Default)]
pub(crate) struct Limits {
    domains: Restrictions<ByteString>,
    rr_types: Restrictions<u16>,
    deny_allow: Vec<ByteString>,
    tags: Restrictions<ByteString>,
    clients: Restrictions<Client>,
    asns: Restrictions<u32>,
    countries: Restrictions<ByteString>,
}

impl Limits {
    fn is_empty(&self) -> bool {
        self.specs() == 0
    }

    fn specs(&self) -> u32 {
        u32::from(!self.domains.is_empty())
            + u32::from(!self.rr_types.is_empty())
            + u32::from(!self.deny_allow.is_empty())
            + u32::from(!self.tags.is_empty())
            + u32::from(!self.clients.is_empty())
            + u32::from(!self.asns.is_empty() || !self.countries.is_empty())
    }

    fn matches(&self, r: &DnsRequest<'_>) -> bool {
        self.domains.allows(|dom| domain_matches(b"", dom))
            && (self.deny_allow.is_empty()
                || (!netutil::is_valid_ip_string(r.hostname)
                    && !self
                        .deny_allow
                        .iter()
                        .any(|d| domain_matches(r.hostname, d))))
            && self.rr_types.allows(|t| *t == r.rr_type)
            && self.tags.allows(|t| r.client_tags.contains(&t.as_bytes()))
            && self.clients.allows(|c| c.matches(r))
            && self.matches_geoip(r)
    }

    fn matches_geoip(&self, r: &DnsRequest<'_>) -> bool {
        if !r.answer {
            return self.asns.is_empty() && self.countries.is_empty();
        }
        let country = |c: &ByteString| r.response_country.as_bytes().eq_ignore_ascii_case(c);
        !self.asns.deny.contains(&r.response_asn)
            && !self.countries.deny.iter().any(country)
            && ((self.asns.allow.is_empty() && self.countries.allow.is_empty())
                || self.asns.allow.contains(&r.response_asn)
                || self.countries.allow.iter().any(country))
    }
}

pub(crate) fn same_badfilter_limits(a: Option<&Limits>, b: Option<&Limits>) -> bool {
    let empty = Limits::default();
    let a = a.unwrap_or(&empty);
    let b = b.unwrap_or(&empty);
    // The Go comparison omits dns types, denyallow, and dnsrewrite.
    a.domains == b.domains
        && a.tags == b.tags
        && a.clients == b.clients
        && a.asns == b.asns
        && a.countries == b.countries
}

fn split_pattern(text: &[u8]) -> (&[u8], Cow<'_, [u8]>) {
    if text.starts_with(b"/") && text.ends_with(b"/") && !pattern::contains(text, b"replace=") {
        return (text, Cow::Borrowed(b""));
    }

    let mut escaped = false;
    for (i, &b) in text.iter().enumerate().rev() {
        if b != b'$' {
            continue;
        }
        if i != 0 && text[i - 1] == b'\\' {
            escaped = true;
        } else {
            let options = &text[i + 1..];
            let options = if escaped {
                replace_pair(options, b'$', b'$')
            } else {
                Cow::Borrowed(options)
            };
            return (&text[..i], options);
        }
    }

    (text, Cow::Borrowed(b""))
}

fn replace_pair(input: &[u8], escaped: u8, replacement: u8) -> Cow<'_, [u8]> {
    let Some(first) = input.windows(2).position(|w| w == [b'\\', escaped]) else {
        return Cow::Borrowed(input);
    };
    let mut out = Vec::with_capacity(input.len() - 1);
    out.extend_from_slice(&input[..first]);
    let mut rest = &input[first..];
    while let Some((&b, tail)) = rest.split_first() {
        if b == b'\\' && tail.first() == Some(&escaped) {
            out.push(replacement);
            rest = &tail[1..];
        } else {
            out.push(b);
            rest = tail;
        }
    }
    Cow::Owned(out)
}

fn split_escaped(input: &[u8], sep: u8) -> Vec<Cow<'_, [u8]>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'\\' && input.get(i + 1) == Some(&sep) {
            i += 2;
        } else {
            if input[i] == sep {
                if i != start {
                    parts.push(replace_pair(&input[start..i], sep, sep));
                }
                start = i + 1;
            }
            i += 1;
        }
    }
    if i != start {
        parts.push(replace_pair(&input[start..], sep, sep));
    }

    parts
}

fn restricted(value: &[u8]) -> (bool, &[u8]) {
    value
        .strip_prefix(b"~")
        .map_or((false, value), |v| (true, v))
}

fn dns_types(value: &[u8]) -> Result<Restrictions<u16>, String> {
    if value.is_empty() {
        return Err("parsing dns types: empty value".into());
    }
    let mut restrictions = Restrictions::default();
    for (i, part) in value.split(|&b| b == b'|').enumerate() {
        if part.is_empty() {
            return Err(format!("parsing dns type: at index {i}: empty value"));
        }
        let (deny, part) = restricted(part);
        let rr = rr_type(part).map_err(|err| {
            format!("parsing dns type: at index {i}: converting string to RRType: {err}")
        })?;
        restrictions.push(deny, rr);
    }
    Ok(restrictions)
}

fn domains(value: &[u8]) -> Result<Restrictions<ByteString>, String> {
    if value.is_empty() {
        return Err("no domains specified".into());
    }
    let mut restrictions = Restrictions::default();
    for part in value.split(|&b| b == b'|') {
        let (deny, part) = restricted(part);
        if !valid_domain(part) && !part.ends_with(b".*") {
            return Err(format!(
                "invalid domain specified: {}",
                agh_base::bytestring::lossy(value)
            ));
        }
        restrictions.push(deny, ByteString::from(part));
    }
    Ok(restrictions)
}

pub(crate) fn valid_domain(name: &[u8]) -> bool {
    if name.len() > 253 {
        return false;
    }

    let mut labels = name.rsplit(|&b| b == b'.');
    let tld = labels.next().unwrap_or_default();
    tld.len() >= 2
        && tld.first().is_some_and(u8::is_ascii_alphabetic)
        && tld.last().is_some_and(u8::is_ascii_alphabetic)
        && valid_label(tld)
        && labels.all(valid_label)
}

fn valid_label(label: &[u8]) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && (!label.starts_with(b"xn--") || label.len() >= 8)
        && label.first() != Some(&b'-')
        && label.last() != Some(&b'-')
        && label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

fn domain_matches(domain: &[u8], rule: &[u8]) -> bool {
    if rule == domain || is_subdomain(domain, rule) {
        return true;
    }
    let Some(prefix) = rule
        .strip_suffix(b"*")
        .filter(|prefix| prefix.ends_with(b"."))
    else {
        return false;
    };
    let has_label = domain.starts_with(prefix)
        || (domain
            .windows(prefix.len())
            .position(|w| w == prefix)
            .is_some_and(|i| i > 0)
            && domain
                .windows(prefix.len() + 1)
                .position(|w| w[0] == b'.' && &w[1..] == prefix)
                .is_some_and(|i| i > 0));
    if !has_label {
        return false;
    }
    let (suffix, icann) = public_suffix(domain);
    let prefix_end = domain.len() - suffix.len();
    icann && !suffix.is_empty() && domain[..prefix_end].ends_with(prefix)
}

fn tags(value: &[u8]) -> Result<Restrictions<ByteString>, String> {
    if value.is_empty() {
        return Err("empty value".into());
    }

    let mut restrictions = Restrictions::default();
    for part in value.split(|&b| b == b'|') {
        let (deny, part) = restricted(part);
        if !part
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
        {
            return Err(format!("invalid ctag specified: {}", quote(value)));
        }
        restrictions.push(deny, ByteString::from(part));
    }
    restrictions.dedup();
    Ok(restrictions)
}

#[derive(Debug, PartialEq, Eq)]
enum Client {
    Id(ByteString),
    Network(Prefix),
}

impl Client {
    fn matches(&self, request: &DnsRequest<'_>) -> bool {
        match self {
            Self::Id(id) => request.client_identifiers.contains(&id.as_bytes()),
            Self::Network(net) => net.contains(request.client_ip.clone()),
        }
    }
}

fn clients(value: &[u8]) -> Result<Restrictions<Client>, String> {
    if value.is_empty() {
        return Err("empty value".into());
    }

    let mut restrictions = Restrictions {
        allow: Vec::new(),
        deny: Vec::new(),
    };
    for part in split_escaped(value, b'|') {
        let (deny, name) = restricted(&part);
        let quoted =
            name.len() >= 2 && matches!(name[0], b'\'' | b'"') && name[0] == name[name.len() - 1];
        let name = if quoted {
            let quote = name[0];
            let name = replace_pair(&name[1..name.len() - 1], b',', b',');
            Cow::Owned(replace_pair(&name, quote, quote).into_owned())
        } else {
            replace_pair(name, b',', b',')
        };
        if name.is_empty() {
            return Err(format!(
                "invalid $client value: invalid value {}",
                quote(&part)
            ));
        }
        let client = if let Some(ip) = Addr::try_parse(&name) {
            let bits = ip.bit_len();
            Client::Network(Prefix::from_addr(ip, bits).masked())
        } else if let Ok(net) = Prefix::parse(&name) {
            Client::Network(net.masked())
        } else {
            Client::Id(ByteString::from(name.into_owned()))
        };
        restrictions.push(deny, client);
    }
    let cmp = |a: &Client, b: &Client| match (a, b) {
        (Client::Id(a), Client::Id(b)) => a.cmp(b),
        (Client::Network(a), Client::Network(b)) => {
            a.bits().cmp(&b.bits()).then(a.addr().cmp(&b.addr()))
        }
        (Client::Id(_), Client::Network(_)) => std::cmp::Ordering::Less,
        (Client::Network(_), Client::Id(_)) => std::cmp::Ordering::Greater,
    };
    restrictions.allow.sort_unstable_by(cmp);
    restrictions.allow.dedup();
    restrictions.deny.sort_unstable_by(cmp);
    restrictions.deny.dedup();

    Ok(restrictions)
}

fn geoip(value: &[u8]) -> Result<(Restrictions<u32>, Restrictions<ByteString>), String> {
    let mut asns = Restrictions::default();
    let mut countries = Restrictions::default();
    for (i, part) in value.split(|&b| b == b'|').enumerate() {
        let (deny, part) = restricted(part);
        if part.is_empty() {
            return Err(format!("parsing geoip value at index {i}: empty value"));
        }
        match part {
            b"--" => countries.push(deny, ByteString::new()),
            b"AS--" => asns.push(deny, 0),
            [b'A', b'S', digits @ ..] if !digits.is_empty() => {
                let asn = parse_uint(digits, 10, 32).map_err(|err| {
                    format!("parsing geoip value at index {i}: parsing asn: {err}")
                })?;
                asns.push(deny, asn as u32);
            }
            _ => countries.push(deny, ByteString::from(to_lower_bytes(part).into_owned())),
        }
    }
    asns.dedup();
    countries.dedup();

    Ok((asns, countries))
}
