use std::collections::{HashMap, HashSet, VecDeque};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

use agh_base::bytestring::lossy;
use agh_base::netip::Addr;
use agh_base::stringutil::trim_space_bytes;
use regex::Regex;

use crate::DnsRequest;
use crate::pattern::{self, HostUrl};
use crate::rewrite::DnsRewrite;
use crate::rule::{
    self, BADFILTER, COOKIE, CSP, IMPORTANT, NetworkSpec, REDIRECT, REPLACE, STEALTH,
};

/// One complete list. The engine keeps the original byte buffer.
#[derive(Debug)]
pub struct RuleList {
    pub id: u64,
    pub text: Box<[u8]>,
}

impl RuleList {
    pub fn new(id: u64, text: impl Into<Box<[u8]>>) -> Self {
        Self {
            id,
            text: text.into(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum RuleKind {
    AsciiDomain { allow: bool },
    Network(u32),
    Host(u32),
}

#[derive(Clone, Copy, Debug)]
struct RuleEntry {
    start: u32,
    end: u32,
    list: u32,
    kind: RuleKind,
    next: Option<NonZeroU32>,
}

#[derive(Debug)]
struct ShortcutBucket {
    first: u32,
    last: u32,
    len: u32,
}

/// Fast lookup by the selected five-byte shortcut. This index is kept in the
/// exact order required by Go, even when two matching rules have equal priority.
#[derive(Debug)]
pub struct DnsEngine {
    lists: Vec<RuleList>,
    rules: Vec<RuleEntry>,
    network: Vec<NetworkSpec>,
    host_ips: Vec<Addr>,
    shortcuts: HashMap<[u8; 5], ShortcutBucket>,
    hosts: HashMap<Box<[u8]>, Vec<u32>>,
    no_index: Vec<u32>,
    regexps: Mutex<RegexCache>,
}

impl DnsEngine {
    /// Parses rules, ignoring comments, invalid rules, and web-only rules.
    /// Duplicate list IDs are rejected.
    pub fn new(lists: impl IntoIterator<Item = RuleList>) -> Result<Self, String> {
        let lists: Vec<_> = lists.into_iter().collect();
        let mut ids = HashSet::with_capacity(lists.len());
        for (i, list) in lists.iter().enumerate() {
            if !ids.insert(list.id) {
                return Err(format!("at index {i}: id: duplicated value: {}", list.id));
            }
        }
        let mut e = Self {
            lists: Vec::new(),
            rules: Vec::new(),
            network: Vec::new(),
            host_ips: Vec::new(),
            shortcuts: HashMap::new(),
            hosts: HashMap::new(),
            no_index: Vec::new(),
            regexps: Mutex::default(),
        };

        let mut seen_no_index = HashSet::new();
        for (list_id, list) in lists.iter().enumerate() {
            let list_id = u32::try_from(list_id).map_err(|_| "too many filter lists")?;
            e.load_list(list_id, &list.text, &mut seen_no_index)?;
        }
        e.lists = lists;

        Ok(e)
    }

    /// Count of host and network rules loaded in the engine.
    pub fn rules_count(&self) -> usize {
        self.rules.len()
    }

    /// Matches one hostname request.
    pub fn match_request<'e>(&'e self, request: &DnsRequest<'_>) -> DnsResult<'e> {
        let mut result = DnsResult::default();
        self.match_request_into(request, &mut result);
        result
    }

    /// Matches and fills a reusable result, keeping the allocations it already owns.
    pub fn match_request_into<'e>(&'e self, request: &DnsRequest<'_>, result: &mut DnsResult<'e>) {
        result.reset();
        if request.hostname.is_empty() {
            return;
        }
        let url = HostUrl::new(request.hostname);
        let mut collect = |index| {
            if let Some(rule) = self.check(index, request, &url) {
                result.network_rules.push(rule);
            }
        };

        // Go omits the last window, and visits repeated windows repeatedly.
        let count = url.bytes().len().saturating_sub(5);
        for window in url.bytes().windows(5).take(count) {
            if let Some(bucket) = self.shortcuts.get(window) {
                let mut id = bucket.first;
                loop {
                    collect(id);
                    let Some(next) = self.rules[id as usize].next else {
                        break;
                    };
                    id = next.get();
                }
            }
        }
        // The source-domain index is empty for DNS: the Go engine excludes
        // rules with source-domain restrictions when loading them.
        self.no_index.iter().copied().for_each(collect);
        result.network_rule = basic_rule(&result.network_rules);
        if result.network_rule.is_some() {
            return;
        }

        if let Some(ids) = self.hosts.get(request.hostname) {
            for &id in ids {
                let rule = self.rules[id as usize];
                if let RuleKind::Host(ip_index) = rule.kind {
                    let ip = &self.host_ips[ip_index as usize];
                    let host = HostRule {
                        ip,
                        text: self.text(rule),
                        list_id: self.lists[rule.list as usize].id,
                    };
                    if ip.is_4() {
                        result.host_rules_v4.push(host);
                    } else {
                        result.host_rules_v6.push(host);
                    }
                }
            }
        }
    }

    fn load_list<'a>(
        &mut self,
        list: u32,
        text: &'a [u8],
        seen: &mut HashSet<&'a [u8]>,
    ) -> Result<(), String> {
        let mut offset = 0_u32;
        for line in text.split_inclusive(|&b| b == b'\n') {
            let mut entry = RuleEntry {
                start: offset,
                end: offset,
                list,
                kind: RuleKind::AsciiDomain { allow: false },
                next: None,
            };
            let len = u32::try_from(line.len()).map_err(|_| "filter list exceeds 4 GiB")?;
            offset = offset.checked_add(len).ok_or("filter list exceeds 4 GiB")?;

            let input = trim_space_bytes(line);
            if input.is_empty() {
                continue;
            }
            let start = input.as_ptr() as usize - line.as_ptr() as usize;
            entry.start += start as u32;
            entry.end = entry.start + input.len() as u32;

            if let Some((domain, allow)) = ascii_domain(input) {
                entry.kind = RuleKind::AsciiDomain { allow };
                self.add_network(entry, input, domain, seen)?;
            } else if rule::is_ignored(input) {
                continue;
            } else if let Some((ip, names)) = hosts_line(input) {
                let ip_idx =
                    u32::try_from(self.host_ips.len()).map_err(|_| "too many host rules")?;
                self.host_ips.push(ip);
                entry.kind = RuleKind::Host(ip_idx);
                let id = self.push(entry)?;
                for name in names {
                    if let Some(values) = self.hosts.get_mut(name) {
                        values.push(id);
                    } else {
                        self.hosts.insert(Box::from(name), vec![id]);
                    }
                }
            } else if let Ok(spec) = NetworkSpec::parse(input)
                && spec.is_host_level()
            {
                let spec_idx =
                    u32::try_from(self.network.len()).map_err(|_| "too many network rules")?;
                entry.kind = RuleKind::Network(spec_idx);
                if self.add_network(entry, input, &spec.shortcut, seen)? {
                    self.network.push(spec);
                }
            }
        }

        Ok(())
    }

    fn push(&mut self, entry: RuleEntry) -> Result<u32, String> {
        let id = u32::try_from(self.rules.len()).map_err(|_| "too many filter rules")?;
        self.rules.push(entry);
        Ok(id)
    }

    fn add_network<'a>(
        &mut self,
        entry: RuleEntry,
        line: &'a [u8],
        shortcut: &[u8],
        seen: &mut HashSet<&'a [u8]>,
    ) -> Result<bool, String> {
        let key = self.select_window(shortcut);
        if key.is_none() && !seen.insert(line) {
            return Ok(false);
        }
        let id = self.push(entry)?;
        if let Some(key) = key {
            if let Some(bucket) = self.shortcuts.get_mut(&key) {
                self.rules[bucket.last as usize].next = NonZeroU32::new(id);
                bucket.last = id;
                bucket.len += 1;
            } else {
                self.shortcuts.insert(
                    key,
                    ShortcutBucket {
                        first: id,
                        last: id,
                        len: 1,
                    },
                );
            }
        } else {
            self.no_index.push(id);
        }

        Ok(true)
    }

    fn select_window(&self, shortcut: &[u8]) -> Option<[u8; 5]> {
        if shortcut.len() <= 5 || is_any_url(shortcut) {
            return None;
        }

        let mut best = None;
        let mut min_len = u32::MAX;
        for win in shortcut.windows(5).take(shortcut.len() - 5) {
            let key = [win[0], win[1], win[2], win[3], win[4]];
            let Some(bucket) = self.shortcuts.get(&key) else {
                return Some(key);
            };
            if bucket.len < min_len {
                best = Some(key);
                min_len = bucket.len;
            }
        }

        best
    }

    fn check<'e>(
        &'e self,
        index: u32,
        request: &DnsRequest<'_>,
        url: &HostUrl<'_>,
    ) -> Option<MatchedNetworkRule<'e>> {
        let entry = self.rules[index as usize];
        let text = self.text(entry);
        let list_id = self.lists[entry.list as usize].id;
        match entry.kind {
            RuleKind::AsciiDomain { allow } => {
                let domain = &text[if allow { 4 } else { 2 }..text.len() - 1];
                if (domain.len() > 1 && !pattern::contains(url.bytes(), domain))
                    || !pattern::matches_ascii_domain(domain, request.hostname)
                {
                    return None;
                }
                Some(MatchedNetworkRule {
                    text,
                    list_id,
                    allow,
                    spec: None,
                })
            }
            RuleKind::Network(spec_index) => {
                let spec = &self.network[spec_index as usize];
                if !spec.matches(request, url, |target| self.regexp(index, spec, target)) {
                    return None;
                }
                Some(MatchedNetworkRule {
                    text,
                    list_id,
                    allow: spec.allow,
                    spec: Some(spec),
                })
            }
            RuleKind::Host(_) => None,
        }
    }

    fn text(&self, entry: RuleEntry) -> &[u8] {
        &self.lists[entry.list as usize].text[entry.start as usize..entry.end as usize]
    }

    fn regexp(&self, id: u32, rule: &NetworkSpec, target: &[u8]) -> bool {
        let regexp = self
            .regexps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id, rule);
        regexp.is_some_and(|re| re.is_match(&lossy(target)))
    }
}

#[derive(Debug, Default)]
struct RegexCache {
    entries: VecDeque<(u32, Option<Arc<Regex>>)>,
}

impl RegexCache {
    fn get(&mut self, id: u32, rule: &NetworkSpec) -> Option<Arc<Regex>> {
        if let Some(i) = self.entries.iter().position(|(key, _)| *key == id)
            && let Some(entry) = self.entries.remove(i)
        {
            let re = entry.1.clone();
            self.entries.push_back(entry);
            return re;
        }

        let re = rule.compile_regexp().map(Arc::new);
        if self.entries.len() == 32 {
            self.entries.pop_front();
        }
        self.entries.push_back((id, re.clone()));
        re
    }
}

fn ascii_domain(text: &[u8]) -> Option<(&[u8], bool)> {
    let (text, allow) = text
        .strip_prefix(b"@@")
        .map_or((text, false), |s| (s, true));
    let stem = text.strip_prefix(b"||")?.strip_suffix(b"^")?;
    if stem.is_empty()
        || !stem.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return None;
    }

    Some((stem, allow))
}

fn hosts_line(line: &[u8]) -> Option<(Addr, impl Iterator<Item = &[u8]>)> {
    let line = match line.iter().position(|&b| b == b'#') {
        Some(comment) if comment != 0 => &line[..comment - 1],
        _ => line,
    };
    let names = || {
        line.split(|&b| matches!(b, b' ' | b'\t'))
            .filter(|part| !part.is_empty())
    };
    let mut fields = names();
    let first = fields.next()?;
    if fields.clone().next().is_some() {
        Some((Addr::try_parse(first)?, fields))
    } else {
        if !rule::valid_domain(first) {
            return None;
        }

        Some((Addr::from_4([0; 4]), names()))
    }
}

fn is_any_url(shortcut: &[u8]) -> bool {
    [
        (b"ws:".as_slice(), 6),
        (b"wss:", 7),
        (b"|ws", 8),
        (b"http", 9),
        (b"|http", 10),
    ]
    .iter()
    .any(|&(prefix, limit)| shortcut.len() < limit && shortcut.starts_with(prefix))
}

/// A matching network rule and its original list and text.
#[derive(Clone, Copy, Debug)]
pub struct MatchedNetworkRule<'a> {
    text: &'a [u8],
    list_id: u64,
    allow: bool,
    spec: Option<&'a NetworkSpec>,
}

impl<'a> MatchedNetworkRule<'a> {
    pub fn text(self) -> &'a [u8] {
        self.text
    }

    pub fn list_id(self) -> u64 {
        self.list_id
    }

    pub fn is_allow(self) -> bool {
        self.allow
    }

    pub fn is_important(self) -> bool {
        self.enabled() & IMPORTANT != 0
    }

    pub fn rewrite(self) -> Option<&'a DnsRewrite> {
        self.spec.and_then(|spec| spec.rewrite.as_deref())
    }

    fn enabled(self) -> u32 {
        self.spec.map_or(0, |spec| spec.enabled)
    }

    fn pattern(self) -> &'a [u8] {
        self.spec.map_or_else(
            || self.text.strip_prefix(b"@@").unwrap_or(self.text),
            |spec| spec.pattern.as_bytes(),
        )
    }

    fn has_priority_over(self, other: Self) -> bool {
        let own_flags = self.enabled();
        let other_flags = other.enabled();
        if self.is_important() != other.is_important() {
            return self.is_important();
        }
        if self.allow != other.allow {
            return self.allow;
        }
        if own_flags & REDIRECT != 0 && other_flags & REDIRECT == 0 {
            return true;
        }

        self.spec.map_or(0, NetworkSpec::specs) > other.spec.map_or(0, NetworkSpec::specs)
    }

    fn negates(self, other: Self) -> bool {
        let a = self.spec;
        let b = other.spec;

        self.allow == other.allow
            && self.pattern() == other.pattern()
            && self.enabled() ^ BADFILTER == other.enabled()
            && a.map_or(0, |spec| spec.disabled) == b.map_or(0, |spec| spec.disabled)
            && a.map_or(0, |spec| spec.permits) == b.map_or(0, |spec| spec.permits)
            && a.map_or(0, |spec| spec.denies) == b.map_or(0, |spec| spec.denies)
            && rule::same_badfilter_limits(
                a.and_then(|spec| spec.limits.as_deref()),
                b.and_then(|spec| spec.limits.as_deref()),
            )
    }
}

/// A matching hosts-file rule.
#[derive(Clone, Copy, Debug)]
pub struct HostRule<'a> {
    pub ip: &'a Addr,
    pub text: &'a [u8],
    pub list_id: u64,
}

/// All matched rules and the selected basic or hosts-file rule(s).
#[derive(Debug, Default)]
pub struct DnsResult<'a> {
    pub network_rule: Option<MatchedNetworkRule<'a>>,
    pub host_rules_v4: Vec<HostRule<'a>>,
    pub host_rules_v6: Vec<HostRule<'a>>,
    pub network_rules: Vec<MatchedNetworkRule<'a>>,
}

impl<'a> DnsResult<'a> {
    pub fn matched(&self) -> bool {
        self.network_rule.is_some()
            || !self.host_rules_v4.is_empty()
            || !self.host_rules_v6.is_empty()
    }

    pub fn reset(&mut self) {
        self.network_rule = None;
        self.host_rules_v4.clear();
        self.host_rules_v6.clear();
        self.network_rules.clear();
    }

    pub fn dns_rewrites_all(&self) -> impl Iterator<Item = MatchedNetworkRule<'a>> + '_ {
        self.network_rules
            .iter()
            .copied()
            .filter(|r| r.rewrite().is_some())
    }

    /// Includes effective DNS rewrites after applying matching exceptions in the
    /// same order as the reference engine.
    pub fn dns_rewrites(&self) -> Vec<MatchedNetworkRule<'a>> {
        let mut rewrites: Vec<_> = self.dns_rewrites_all().collect();
        let mut i = 0;
        while let Some(&rule) = rewrites.get(i) {
            if !rule.is_allow() {
                i += 1;
                continue;
            }

            rewrites.remove(i);
            let Some(exception) = rule.rewrite() else {
                continue;
            };
            rewrites.retain(|r| {
                r.rewrite().is_some_and(|rewrite| {
                    !exception.excepts(rewrite, rule.is_important(), r.is_important())
                })
            });

            // An exception can remove results before the current position.
            // Go advances to the same original index after each retention.
        }

        rewrites
    }
}

fn basic_rule<'a>(rules: &[MatchedNetworkRule<'a>]) -> Option<MatchedNetworkRule<'a>> {
    let mut best = None;
    let mut visit = |rule: MatchedNetworkRule<'a>| {
        let flags = rule.enabled();
        if rule.rewrite().is_some() || flags & (COOKIE | CSP | STEALTH) != 0 {
            return true;
        }
        if flags & REPLACE != 0 {
            return false;
        }
        if best.is_none_or(|current| rule.has_priority_over(current)) {
            best = Some(rule);
        }
        true
    };
    let badfilters = || {
        rules
            .iter()
            .copied()
            .filter(|r| r.enabled() & BADFILTER != 0)
    };
    if badfilters().next().is_some() {
        for bad in badfilters() {
            for &rule in rules {
                if rule.enabled() & BADFILTER == 0 && !bad.negates(rule) && !visit(rule) {
                    return None;
                }
            }
        }
    } else {
        for &rule in rules {
            if !visit(rule) {
                return None;
            }
        }
    }

    best
}
