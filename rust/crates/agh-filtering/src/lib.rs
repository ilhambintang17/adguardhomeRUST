//! Runtime DNS filtering behavior from `internal/filtering`.

use agh_base::netip::Addr;
use agh_urlfilter::{DnsEngine, DnsRequest, RewriteValue, RuleList};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// The filtering result reason, with the numeric values used by Go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    #[default]
    NotFilteredNotFound = 0,
    NotFilteredAllowList = 1,
    NotFilteredError = 2,
    FilteredBlockList = 3,
    FilteredSafeBrowsing = 4,
    FilteredParental = 5,
    FilteredInvalid = 6,
    FilteredSafeSearch = 7,
    FilteredBlockedService = 8,
    Rewritten = 9,
    RewrittenAutoHosts = 10,
    RewrittenRule = 11,
}

impl Reason {
    /// The API string returned for this reason by AdGuard Home.
    pub const fn api_name(self) -> &'static str {
        match self {
            Self::NotFilteredNotFound => "NotFilteredNotFound",
            Self::NotFilteredAllowList => "NotFilteredWhiteList",
            Self::NotFilteredError => "NotFilteredError",
            Self::FilteredBlockList => "FilteredBlackList",
            Self::FilteredSafeBrowsing => "FilteredSafeBrowsing",
            Self::FilteredParental => "FilteredParental",
            Self::FilteredInvalid => "FilteredInvalid",
            Self::FilteredSafeSearch => "FilteredSafeSearch",
            Self::FilteredBlockedService => "FilteredBlockedService",
            Self::Rewritten => "Rewrite",
            Self::RewrittenAutoHosts => "RewriteEtcHosts",
            Self::RewrittenRule => "RewriteRule",
        }
    }

    /// Whether a checker found a matching rule.
    pub const fn matched(self) -> bool {
        !matches!(self, Self::NotFilteredNotFound)
    }
}

/// A rule that contributed to the returned result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResultRule {
    /// The rule text.
    pub text: String,
    /// The filter-list identifier.
    pub filter_list_id: i64,
    /// The IP attached to a hosts-file rule, if any.
    pub ip: Option<String>,
}

/// The runtime result of checking one hostname.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Result {
    /// Whether the request must be blocked.
    pub is_filtered: bool,
    /// Why the request was filtered, allowed, or rewritten.
    pub reason: Reason,
    /// Matching rule records.
    pub rules: Vec<ResultRule>,
    /// The canonical name returned by a rewrite, if any.
    pub canon_name: Option<String>,
    /// The addresses returned by a legacy address rewrite.
    pub ip_list: Vec<String>,
    /// The DNS rewrite payload from an adblock `$dnsrewrite` rule.
    pub dns_rewrite: Option<DnsRewriteResult>,
    /// The blocked service that supplied the matching rule, if any.
    pub service_name: Option<String>,
}

/// DNS records or response code returned by a `$dnsrewrite` rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsRewriteResult {
    /// DNS response code.
    pub rcode: u16,
    /// Text-form record values grouped by DNS record type.  `None` preserves a
    /// Go nil record slice in an `/etc/hosts` family-mismatch response.
    pub response: std::collections::BTreeMap<u16, Option<Vec<String>>>,
}

/// A filtering rule list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterList {
    /// The list identifier.
    pub id: u64,
    /// The list contents.
    pub text: Vec<u8>,
}

/// A legacy DNS rewrite configured outside filtering rule lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyRewrite {
    /// Exact hostname or wildcard suffix such as `*.example.test`.
    pub domain: String,
    /// An address, `A`, or `AAAA`.
    pub answer: String,
    /// Whether this rewrite is active.
    pub enabled: bool,
}

struct LegacyRewriteCandidate<'a> {
    rewrite: &'a LegacyRewrite,
    rr_type: u16,
    ip: Option<IpAddr>,
}

/// A blocked service and its filtering rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockedService {
    /// The service identifier shown in the result.
    pub name: String,
    /// The service's rule-list text.
    pub rules: Vec<u8>,
    /// The weekly schedule during which the service is paused.
    pub schedule: Option<agh_json::schedule::Weekly>,
}

/// An IP and hostname from the operating system hosts files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostsEntry {
    /// The IP address in text form.
    pub ip: String,
    /// The hostname associated with the address.
    pub host: String,
}

/// Per-request filtering settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// Whether DNS filtering is enabled for the client.
    pub filtering_enabled: bool,
    /// Whether protection is enabled for the client.
    pub protection_enabled: bool,
    /// Whether Safe Browsing is enabled for the client.
    pub safe_browsing_enabled: bool,
    /// Whether parental control is enabled for the client.
    pub parental_enabled: bool,
    /// Whether Safe Search is enabled for the client.
    pub safe_search_enabled: bool,
    /// Client IP used by filtering modifiers.
    pub client_ip: Addr,
    /// Client tags used by filtering rules.
    pub client_tags: Vec<Vec<u8>>,
    /// Client identifiers used by filtering rules.
    pub client_identifiers: Vec<Vec<u8>>,
}

/// A pluggable hostname checker for Safe Browsing or parental control.
pub trait Checker: Send + Sync {
    /// Returns whether `host` should be blocked, or a lookup error.
    fn check(&self, host: &str) -> std::result::Result<bool, String>;
}

/// A result supplied by a Safe Search provider.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SafeSearchResult {
    /// The canonical name returned for a CNAME-style rewrite.
    pub canon_name: Option<String>,
    /// The addresses returned for an address-style rewrite.
    pub ip_list: Vec<String>,
    /// Matching rule records, when the rewrite supplies addresses for this type.
    pub rules: Vec<ResultRule>,
}

/// A pluggable Safe Search provider.
pub trait SafeSearch: Send + Sync {
    /// Checks one host and DNS type.
    fn check(
        &self,
        host: &str,
        rr_type: u16,
    ) -> std::result::Result<Option<SafeSearchResult>, String>;
}

/// Safe Search providers selected for the built-in DNS rewrite engine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SafeSearchConfig {
    /// Whether any Safe Search provider is enabled.
    pub enabled: bool,
    /// Whether Bing Safe Search is enabled.
    pub bing: bool,
    /// Whether DuckDuckGo Safe Search is enabled.
    pub duckduckgo: bool,
    /// Whether Ecosia Safe Search is enabled.
    pub ecosia: bool,
    /// Whether Google Safe Search is enabled.
    pub google: bool,
    /// Whether Pixabay Safe Search is enabled.
    pub pixabay: bool,
    /// Whether Yandex Safe Search is enabled.
    pub yandex: bool,
    /// Whether YouTube Safe Search is enabled.
    pub youtube: bool,
}

/// Safe Search backed by the Go-compatible built-in provider rule lists.
pub struct RulesSafeSearch {
    engine: Option<DnsEngine>,
}

impl RulesSafeSearch {
    /// Builds the selected Safe Search rules into a DNS rewrite engine.
    pub fn new(config: SafeSearchConfig) -> std::result::Result<Self, String> {
        if !config.enabled {
            return Ok(Self { engine: None });
        }

        let mut text = String::new();
        for (enabled, rules) in [
            (config.bing, include_str!("safesearch/bing.txt")),
            (config.duckduckgo, include_str!("safesearch/duckduckgo.txt")),
            (config.ecosia, include_str!("safesearch/ecosia.txt")),
            (config.google, include_str!("safesearch/google.txt")),
            (config.pixabay, include_str!("safesearch/pixabay.txt")),
            (config.yandex, include_str!("safesearch/yandex.txt")),
            (config.youtube, include_str!("safesearch/youtube.txt")),
        ] {
            if enabled {
                text.push_str(rules);
                text.push('\n');
            }
        }

        let engine = if text.is_empty() {
            None
        } else {
            Some(DnsEngine::new([RuleList::new(
                u64::MAX - 4,
                text.into_bytes().into_boxed_slice(),
            )])?)
        };
        Ok(Self { engine })
    }
}

impl SafeSearch for RulesSafeSearch {
    fn check(
        &self,
        host: &str,
        rr_type: u16,
    ) -> std::result::Result<Option<SafeSearchResult>, String> {
        if !matches!(rr_type, 1 | 28 | 65) {
            return Ok(None);
        }
        let Some(engine) = &self.engine else {
            return Ok(None);
        };

        let hostname = host.to_ascii_lowercase();
        let request = DnsRequest {
            hostname: hostname.as_bytes(),
            rr_type,
            ..DnsRequest::default()
        };
        let matched = engine.match_request(&request);
        let Some(result) = process_dns_rewrites(&matched, &hostname) else {
            return Ok(None);
        };
        let ip_list = result
            .dns_rewrite
            .as_ref()
            .and_then(|rewrite| rewrite.response.get(&rr_type))
            .and_then(Option::as_ref)
            .cloned()
            .unwrap_or_default();
        let rules = if matches!(rr_type, 1 | 28) {
            result
                .rules
                .into_iter()
                .zip(&ip_list)
                .map(|(mut rule, ip)| {
                    rule.text.clear();
                    rule.ip = Some(ip.clone());
                    rule
                })
                .collect()
        } else {
            Vec::new()
        };

        Ok(Some(SafeSearchResult {
            canon_name: result.canon_name,
            ip_list: Vec::new(),
            rules,
        }))
    }
}

/// A filtering engine built from allow and block lists.
pub struct FilterEngine {
    allow: Option<DnsEngine>,
    block: Option<DnsEngine>,
    rewrites: Vec<LegacyRewrite>,
    safe_browsing: Option<Arc<dyn Checker>>,
    parental: Option<Arc<dyn Checker>>,
    safe_search: Option<Arc<dyn SafeSearch>>,
    blocked_services: Vec<(String, DnsEngine, Option<agh_json::schedule::Weekly>)>,
    etc_hosts: Vec<HostsEntry>,
}

impl FilterEngine {
    /// Builds the engine from already loaded filter-list bytes.
    pub fn new(
        allow: Vec<FilterList>,
        block: Vec<FilterList>,
    ) -> std::result::Result<Self, String> {
        Self::with_rewrites(allow, block, Vec::new())
    }

    /// Builds the engine and installs legacy rewrite records.
    pub fn with_rewrites(
        allow: Vec<FilterList>,
        block: Vec<FilterList>,
        rewrites: Vec<LegacyRewrite>,
    ) -> std::result::Result<Self, String> {
        let allow = make_engine(allow)?;
        let block = make_engine(block)?;
        Ok(Self {
            allow,
            block,
            rewrites,
            safe_browsing: None,
            parental: None,
            safe_search: None,
            blocked_services: Vec::new(),
            etc_hosts: Vec::new(),
        })
    }

    /// Adds optional Safe Browsing and parental host checkers.
    pub fn with_checkers(
        mut self,
        safe_browsing: Option<Arc<dyn Checker>>,
        parental: Option<Arc<dyn Checker>>,
    ) -> Self {
        self.safe_browsing = safe_browsing;
        self.parental = parental;
        self
    }

    /// Adds a Safe Search provider.
    pub fn with_safe_search(mut self, safe_search: Option<Arc<dyn SafeSearch>>) -> Self {
        self.safe_search = safe_search;
        self
    }

    /// Adds service rules and their current pause state.
    pub fn with_blocked_services(
        mut self,
        services: Vec<BlockedService>,
    ) -> std::result::Result<Self, String> {
        for service in services {
            let engine = DnsEngine::new([RuleList::new(u64::MAX - 1, service.rules)])?;
            self.blocked_services
                .push((service.name, engine, service.schedule));
        }
        Ok(self)
    }

    /// Adds host records, which take precedence over rule lists.
    pub fn with_hosts(mut self, entries: Vec<HostsEntry>) -> Self {
        self.etc_hosts = entries;
        self
    }

    /// Checks a hostname against filtering rules.
    pub fn check_host(
        &self,
        host: &str,
        rr_type: u16,
        settings: &Settings,
    ) -> std::result::Result<Result, String> {
        if host.is_empty() {
            return Ok(Result::default());
        }

        // The runtime caller already performs hostname canonicalization. Keep
        // this API deterministic when called directly as well.
        let hostname = host.to_ascii_lowercase();
        if settings.filtering_enabled {
            if let Some(result) = self.match_legacy_rewrite(&hostname, rr_type) {
                return Ok(result);
            }
            if let Some(result) = self.match_hosts(&hostname, rr_type) {
                return Ok(result);
            }
        }

        let mut client_tags: Vec<_> = settings.client_tags.iter().map(Vec::as_slice).collect();
        client_tags.sort_unstable();
        let mut client_identifiers: Vec<_> = settings
            .client_identifiers
            .iter()
            .map(Vec::as_slice)
            .collect();
        client_identifiers.sort_unstable();
        let request = DnsRequest {
            hostname: hostname.as_bytes(),
            rr_type,
            client_tags: &client_tags,
            client_identifiers: &client_identifiers,
            client_ip: settings.client_ip.clone(),
            ..DnsRequest::default()
        };

        // A matching allow-list entry wins before block-list checks, but only
        // when protection is enabled.
        if settings.filtering_enabled
            && settings.protection_enabled
            && let Some(engine) = &self.allow
        {
            let matched = engine.match_request(&request);
            if matched.matched() {
                return Ok(result_from_dns(
                    &matched,
                    rr_type,
                    Reason::NotFilteredAllowList,
                ));
            }
        }

        if settings.filtering_enabled
            && let Some(engine) = &self.block
        {
            let matched = engine.match_request(&request);
            if let Some(result) = process_dns_rewrites(&matched, &hostname) {
                return Ok(result);
            }
            if matched.matched() && settings.protection_enabled {
                return Ok(result_from_dns(
                    &matched,
                    rr_type,
                    Reason::FilteredBlockList,
                ));
            }
        }

        if settings.protection_enabled {
            for (name, engine, schedule) in &self.blocked_services {
                if schedule
                    .as_ref()
                    .is_some_and(|schedule| schedule.contains(std::time::SystemTime::now()))
                {
                    continue;
                }
                let matched = engine.match_request(&request);
                if matched.matched() {
                    let mut result =
                        result_from_dns(&matched, rr_type, Reason::FilteredBlockedService);
                    result.is_filtered = true;
                    result.service_name = Some(name.clone());
                    return Ok(result);
                }
            }
        }

        if settings.protection_enabled
            && settings.safe_browsing_enabled
            && let Some(checker) = &self.safe_browsing
            && checker.check(&hostname)?
        {
            return Ok(hashprefix_result(
                Reason::FilteredSafeBrowsing,
                -4,
                "adguard-malware-shavar",
            ));
        }
        if settings.protection_enabled
            && settings.parental_enabled
            && let Some(checker) = &self.parental
            && checker.check(&hostname)?
        {
            return Ok(hashprefix_result(
                Reason::FilteredParental,
                -3,
                "parental CATEGORY_BLACKLISTED",
            ));
        }
        if settings.protection_enabled
            && settings.safe_search_enabled
            && let Some(safe_search) = &self.safe_search
            && let Some(rewrite) = safe_search.check(&hostname, rr_type)?
        {
            return Ok(Result {
                is_filtered: true,
                reason: Reason::FilteredSafeSearch,
                rules: rewrite.rules,
                canon_name: rewrite.canon_name,
                ip_list: rewrite.ip_list,
                ..Result::default()
            });
        }

        Ok(Result::default())
    }

    fn match_legacy_rewrite(&self, host: &str, rr_type: u16) -> Option<Result> {
        let (matched, mut rewrites) = legacy_rewrites_for_host(&self.rewrites, host, rr_type);
        if !matched {
            return None;
        }

        let mut result = Result {
            reason: Reason::Rewritten,
            ..Result::default()
        };
        if rewrites.is_empty() {
            return Some(result);
        }

        let original_host = host.to_owned();
        let mut current_host = original_host.clone();
        let mut seen_cnames = std::collections::HashSet::new();
        while let Some(rewrite) = rewrites.first().filter(|rewrite| rewrite.rr_type == 5) {
            let answer = &rewrite.rewrite.answer;
            let pattern = rewrite
                .rewrite
                .domain
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if original_host == *answer || pattern == *answer {
                return None;
            }
            if pattern.starts_with("*.") && current_host == *answer {
                result.canon_name = Some(current_host);
                break;
            }

            current_host.clone_from(answer);
            result.canon_name = Some(current_host.clone());
            if !seen_cnames.insert(current_host.clone()) {
                return Some(result);
            }

            let (next_matched, next_rewrites) =
                legacy_rewrites_for_host(&self.rewrites, &current_host, rr_type);
            if !next_matched {
                break;
            }
            rewrites = next_rewrites;
            if rewrites.is_empty() {
                break;
            }
        }

        for rewrite in rewrites {
            if rewrite.rr_type != rr_type || !matches!(rr_type, 1 | 28) {
                continue;
            }
            let Some(ip) = rewrite.ip else {
                // The configured A/AAAA sentinel permits an upstream lookup.
                return None;
            };
            result.ip_list.push(ip.to_string());
        }

        Some(result)
    }

    fn match_hosts(&self, host: &str, rr_type: u16) -> Option<Result> {
        if !matches!(rr_type, 1 | 12 | 28) {
            return None;
        }

        let reverse = (rr_type == 12).then(|| reverse_address(host)).flatten();
        let mut seen_rules = std::collections::HashSet::new();
        let mut rules = Vec::new();
        let mut answers = Vec::new();

        for entry in &self.etc_hosts {
            let Ok(ip) = entry.ip.parse::<IpAddr>() else {
                continue;
            };
            let host_matches = rr_type != 12 && entry.host.eq_ignore_ascii_case(host);
            let address_matches = reverse.is_some_and(|address| address == ip);
            if !host_matches && !address_matches {
                continue;
            }

            let rule_key = (ip, entry.host.to_ascii_lowercase());
            if !seen_rules.insert(rule_key) {
                continue;
            }
            rules.push(ResultRule {
                text: format!("{ip} {}", entry.host),
                filter_list_id: -1,
                ip: None,
            });

            let answer = match (rr_type, ip) {
                (1, IpAddr::V4(_)) | (28, IpAddr::V6(_)) => Some(ip.to_string()),
                (12, _) => Some(entry.host.clone()),
                _ => None,
            };
            if let Some(answer) = answer
                && !answers.contains(&answer)
            {
                answers.push(answer);
            }
        }

        if rules.is_empty() {
            return None;
        }

        Some(Result {
            reason: Reason::RewrittenAutoHosts,
            rules,
            dns_rewrite: Some(DnsRewriteResult {
                rcode: 0,
                response: [(rr_type, (!answers.is_empty()).then_some(answers))]
                    .into_iter()
                    .collect(),
            }),
            ..Result::default()
        })
    }
}

fn reverse_address(host: &str) -> Option<IpAddr> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if let Some(name) = host.strip_suffix(".in-addr.arpa") {
        let octets = name
            .split('.')
            .rev()
            .map(str::parse::<u8>)
            .collect::<std::result::Result<Vec<_>, _>>()
            .ok()?;
        let [a, b, c, d] = octets.as_slice() else {
            return None;
        };
        return Some(Ipv4Addr::new(*a, *b, *c, *d).into());
    }

    let name = host.strip_suffix(".ip6.arpa")?;
    let nibbles = name.split('.').collect::<Vec<_>>();
    if nibbles.len() != 32 {
        return None;
    }
    let mut address = String::with_capacity(32);
    for nibble in nibbles.into_iter().rev() {
        let byte = *nibble.as_bytes().first()?;
        if nibble.len() != 1 || !byte.is_ascii_hexdigit() {
            return None;
        }
        address.push(byte as char);
    }
    u128::from_str_radix(&address, 16)
        .ok()
        .map(Ipv6Addr::from)
        .map(IpAddr::V6)
}

fn domain_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return pattern == host;
    };

    host.len() > suffix.len()
        && host.ends_with(suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}

fn legacy_rewrites_for_host<'a>(
    rewrites: &'a [LegacyRewrite],
    host: &str,
    rr_type: u16,
) -> (bool, Vec<LegacyRewriteCandidate<'a>>) {
    let mut matched = false;
    let mut candidates = Vec::new();
    for rewrite in rewrites.iter().filter(|rewrite| rewrite.enabled) {
        if !domain_matches(&rewrite.domain, host) {
            continue;
        }
        matched = true;

        let (rewrite_type, ip) = match rewrite.answer.as_str() {
            "A" => (1, None),
            "AAAA" => (28, None),
            _ => match rewrite.answer.parse::<IpAddr>() {
                Ok(ip @ IpAddr::V4(_)) => (1, Some(ip)),
                Ok(ip @ IpAddr::V6(_)) => (28, Some(ip)),
                Err(_) => (5, None),
            },
        };
        let matches_qtype = rewrite_type == 5
            || (matches!(rr_type, 1 | 28) && (rewrite_type == rr_type || ip.is_none()));
        if matches_qtype {
            candidates.push(LegacyRewriteCandidate {
                rewrite,
                rr_type: rewrite_type,
                ip,
            });
        }
    }

    candidates.sort_by(|a, b| {
        if a.rr_type == 5 && b.rr_type != 5 {
            return std::cmp::Ordering::Less;
        }
        if b.rr_type == 5 && a.rr_type != 5 {
            return std::cmp::Ordering::Greater;
        }

        let a_wildcard = a.rewrite.domain.trim_end_matches('.').starts_with("*.");
        let b_wildcard = b.rewrite.domain.trim_end_matches('.').starts_with("*.");
        match (a_wildcard, b_wildcard) {
            (false, true) => std::cmp::Ordering::Less,
            (true, false) => std::cmp::Ordering::Greater,
            _ => b
                .rewrite
                .domain
                .trim_end_matches('.')
                .len()
                .cmp(&a.rewrite.domain.trim_end_matches('.').len()),
        }
    });
    if let Some(wildcard_index) = candidates.iter().position(|candidate| {
        candidate
            .rewrite
            .domain
            .trim_end_matches('.')
            .starts_with("*.")
    }) {
        candidates.truncate(wildcard_index.max(1));
    }

    (matched, candidates)
}

fn process_dns_rewrites(matched: &agh_urlfilter::DnsResult<'_>, host: &str) -> Option<Result> {
    let rewrites = matched.dns_rewrites();
    if rewrites.is_empty() {
        return None;
    }

    let mut result = Result {
        reason: Reason::RewrittenRule,
        ..Result::default()
    };
    let mut rewrite_result = DnsRewriteResult::default();
    for rule in rewrites {
        let Some(rewrite) = rule.rewrite() else {
            continue;
        };
        let result_rule = ResultRule {
            text: String::from_utf8_lossy(rule.text()).into_owned(),
            filter_list_id: rule.list_id() as i64,
            ip: None,
        };
        if !rewrite.new_cname.is_empty() {
            let cname = rewrite.new_cname.to_str_lossy().into_owned();
            if cname.eq_ignore_ascii_case(host) {
                return None;
            }
            result.canon_name = Some(cname);
            result.rules = vec![result_rule];
            return Some(result);
        }
        if rewrite.rcode != 0 {
            rewrite_result.rcode = rewrite.rcode;
            result.dns_rewrite = Some(rewrite_result);
            result.rules = vec![result_rule];
            return Some(result);
        }

        let value = match &rewrite.value {
            RewriteValue::Address(ip) => ip.to_string(),
            RewriteValue::Text(text) => text.to_str_lossy().into_owned(),
            RewriteValue::Mx {
                exchange,
                preference,
            } => {
                format!("{preference} {}", exchange.to_str_lossy())
            }
            RewriteValue::Srv {
                target,
                priority,
                weight,
                port,
            } => format!("{priority} {weight} {port} {}", target.to_str_lossy()),
            RewriteValue::Svcb {
                target, priority, ..
            } => format!("{priority} {}", target.to_str_lossy()),
            RewriteValue::None => String::new(),
        };
        rewrite_result
            .response
            .entry(rewrite.rr_type)
            .or_insert_with(|| Some(Vec::new()))
            .get_or_insert_with(Vec::new)
            .push(value);
        result.rules.push(result_rule);
    }

    result.dns_rewrite = Some(rewrite_result);
    Some(result)
}

fn make_engine(lists: Vec<FilterList>) -> std::result::Result<Option<DnsEngine>, String> {
    if lists.is_empty() {
        return Ok(None);
    }

    DnsEngine::new(
        lists
            .into_iter()
            .map(|list| RuleList::new(list.id, list.text.into_boxed_slice())),
    )
    .map(Some)
}

fn result_from_dns(matched: &agh_urlfilter::DnsResult<'_>, rr_type: u16, reason: Reason) -> Result {
    let mut rules = Vec::new();
    if let Some(rule) = matched.network_rule {
        rules.push(ResultRule {
            text: String::from_utf8_lossy(rule.text()).into_owned(),
            filter_list_id: rule.list_id() as i64,
            ip: None,
        });
    } else {
        let (hosts, include_ip) = match rr_type {
            1 if !matched.host_rules_v4.is_empty() => (&matched.host_rules_v4[..], true),
            28 if !matched.host_rules_v6.is_empty() => (&matched.host_rules_v6[..], true),
            _ if !matched.host_rules_v4.is_empty() => (&matched.host_rules_v4[..1], false),
            _ if !matched.host_rules_v6.is_empty() => (&matched.host_rules_v6[..1], false),
            _ => (&[][..], false),
        };
        for host in hosts {
            rules.push(ResultRule {
                text: String::from_utf8_lossy(host.text).into_owned(),
                filter_list_id: host.list_id as i64,
                ip: include_ip.then(|| host.ip.to_string()),
            });
        }
    }

    Result {
        is_filtered: reason == Reason::FilteredBlockList,
        reason,
        rules,
        canon_name: None,
        ip_list: Vec::new(),
        dns_rewrite: None,
        service_name: None,
    }
}

fn hashprefix_result(reason: Reason, filter_list_id: i64, text: &str) -> Result {
    Result {
        is_filtered: true,
        reason,
        rules: vec![ResultRule {
            text: text.to_owned(),
            filter_list_id,
            ip: None,
        }],
        ..Result::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedChecker(bool);

    impl Checker for FixedChecker {
        fn check(&self, _host: &str) -> std::result::Result<bool, String> {
            Ok(self.0)
        }
    }

    struct FixedSafeSearch(Option<String>);

    impl SafeSearch for FixedSafeSearch {
        fn check(
            &self,
            _host: &str,
            _rr_type: u16,
        ) -> std::result::Result<Option<SafeSearchResult>, String> {
            Ok(self.0.as_ref().map(|canon_name| SafeSearchResult {
                canon_name: Some(canon_name.clone()),
                ip_list: Vec::new(),
                rules: Vec::new(),
            }))
        }
    }

    struct FixedCustomSafeSearch;

    impl SafeSearch for FixedCustomSafeSearch {
        fn check(
            &self,
            _host: &str,
            _rr_type: u16,
        ) -> std::result::Result<Option<SafeSearchResult>, String> {
            Ok(Some(SafeSearchResult {
                canon_name: None,
                ip_list: vec!["192.0.2.1".into()],
                rules: vec![ResultRule {
                    text: "custom safe search".into(),
                    filter_list_id: -5,
                    ip: Some("192.0.2.1".into()),
                }],
            }))
        }
    }

    fn list(id: u64, text: &str) -> FilterList {
        FilterList {
            id,
            text: text.as_bytes().to_vec(),
        }
    }

    #[test]
    fn block_list_matches_the_go_result() {
        let engine =
            FilterEngine::new(Vec::new(), vec![list(101, "||rule-blocked.example^\n")]).unwrap();
        let result = engine
            .check_host(
                "rule-blocked.example",
                1,
                &Settings {
                    filtering_enabled: true,
                    protection_enabled: true,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::FilteredBlockList);
        assert!(result.is_filtered);
        assert_eq!(result.rules[0].text, "||rule-blocked.example^");
        assert_eq!(result.rules[0].filter_list_id, 101);
    }

    #[test]
    fn hosts_syntax_rules_preserve_all_matching_addresses() {
        let engine = FilterEngine::new(
            Vec::new(),
            vec![list(105, "0.0.0.1 host2\n0.0.0.2 host2\n")],
        )
        .unwrap();
        let result = engine
            .check_host(
                "host2",
                1,
                &Settings {
                    filtering_enabled: true,
                    protection_enabled: true,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::FilteredBlockList);
        assert_eq!(result.rules.len(), 2);
        assert_eq!(result.rules[0].ip.as_deref(), Some("0.0.0.1"));
        assert_eq!(result.rules[1].ip.as_deref(), Some("0.0.0.2"));
        assert!(result.is_filtered);
    }

    #[test]
    fn hosts_syntax_rules_match_go_family_and_name_cases() {
        let engine = FilterEngine::new(
            Vec::new(),
            vec![list(
                112,
                "216.239.38.120 google.com www.google.com # safe search\n\
                 ::1 ipv6.com\n\
                 0.0.0.0 block.com\n\
                 0.0.0.1 host2\n\
                 0.0.0.2 host2\n\
                 ::1 host2\n",
            )],
        )
        .unwrap();
        let settings = Settings {
            filtering_enabled: true,
            protection_enabled: true,
            ..Settings::default()
        };

        let google = engine.check_host("google.com", 1, &settings).unwrap();
        assert_eq!(google.reason, Reason::FilteredBlockList);
        assert_eq!(google.rules[0].ip.as_deref(), Some("216.239.38.120"));
        let www_google = engine.check_host("www.google.com", 1, &settings).unwrap();
        assert_eq!(www_google.rules[0].ip.as_deref(), Some("216.239.38.120"));

        let subdomain = engine
            .check_host("subdomain.google.com", 1, &settings)
            .unwrap();
        assert_eq!(subdomain.reason, Reason::NotFilteredNotFound);
        assert_eq!(
            engine
                .check_host("example.org", 1, &settings)
                .unwrap()
                .reason,
            Reason::NotFilteredNotFound
        );

        let block_a = engine.check_host("block.com", 1, &settings).unwrap();
        assert_eq!(block_a.reason, Reason::FilteredBlockList);
        assert_eq!(block_a.rules[0].ip.as_deref(), Some("0.0.0.0"));

        let block_aaaa = engine.check_host("block.com", 28, &settings).unwrap();
        assert_eq!(block_aaaa.reason, Reason::FilteredBlockList);
        assert_eq!(block_aaaa.rules.len(), 1);
        assert_eq!(block_aaaa.rules[0].ip, None);

        let ipv6 = engine.check_host("ipv6.com", 28, &settings).unwrap();
        assert_eq!(ipv6.reason, Reason::FilteredBlockList);
        assert_eq!(ipv6.rules[0].ip.as_deref(), Some("::1"));

        let ipv6_mismatch = engine.check_host("ipv6.com", 1, &settings).unwrap();
        assert_eq!(ipv6_mismatch.reason, Reason::FilteredBlockList);
        assert_eq!(ipv6_mismatch.rules.len(), 1);
        assert_eq!(ipv6_mismatch.rules[0].ip, None);

        let host2_v4 = engine.check_host("host2", 1, &settings).unwrap();
        assert_eq!(host2_v4.reason, Reason::FilteredBlockList);
        assert_eq!(
            host2_v4
                .rules
                .iter()
                .filter_map(|rule| rule.ip.as_deref())
                .collect::<Vec<_>>(),
            ["0.0.0.1", "0.0.0.2"]
        );

        let host2_v6 = engine.check_host("host2", 28, &settings).unwrap();
        assert_eq!(host2_v6.reason, Reason::FilteredBlockList);
        assert_eq!(host2_v6.rules.len(), 1);
        assert_eq!(host2_v6.rules[0].ip.as_deref(), Some("::1"));
    }

    #[test]
    fn client_tag_modifiers_use_the_per_request_settings() {
        let engine = FilterEngine::new(
            Vec::new(),
            vec![list(109, "||tagged.example^$ctag=trusted\n")],
        )
        .unwrap();
        let result = engine
            .check_host(
                "tagged.example",
                1,
                &Settings {
                    filtering_enabled: true,
                    protection_enabled: true,
                    client_tags: vec![b"trusted".to_vec()],
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::FilteredBlockList);
        assert!(result.is_filtered);
    }

    #[test]
    fn allow_list_precedes_matching_block_rule() {
        let engine = FilterEngine::new(
            vec![list(104, "@@||allow.example^\n")],
            vec![list(103, "||allow.example^\n")],
        )
        .unwrap();
        let result = engine
            .check_host(
                "allow.example",
                1,
                &Settings {
                    filtering_enabled: true,
                    protection_enabled: true,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::NotFilteredAllowList);
        assert!(!result.is_filtered);
        assert_eq!(result.rules[0].text, "@@||allow.example^");
        assert_eq!(result.rules[0].filter_list_id, 104);
    }

    #[test]
    fn legacy_rewrite_runs_when_protection_is_disabled() {
        let engine = FilterEngine::with_rewrites(
            Vec::new(),
            vec![list(107, "||both.example^\n")],
            vec![LegacyRewrite {
                domain: "*.local.example".into(),
                answer: "192.0.2.55".into(),
                enabled: true,
            }],
        )
        .unwrap();
        let result = engine
            .check_host(
                "box.local.example",
                1,
                &Settings {
                    filtering_enabled: true,
                    protection_enabled: false,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::Rewritten);
        assert_eq!(result.ip_list, ["192.0.2.55"]);
        assert!(!result.is_filtered);
    }

    #[test]
    fn dnsrewrite_rule_runs_when_protection_is_disabled() {
        let engine = FilterEngine::new(
            Vec::new(),
            vec![list(
                108,
                "||rewrite-rule.test^$dnsrewrite=NOERROR;A;192.0.2.77\n",
            )],
        )
        .unwrap();
        let result = engine
            .check_host(
                "rewrite-rule.test",
                1,
                &Settings {
                    filtering_enabled: true,
                    protection_enabled: false,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::RewrittenRule);
        let rewrite = result.dns_rewrite.unwrap();
        assert_eq!(rewrite.response[&1].as_ref().unwrap(), &["192.0.2.77"]);
    }

    #[test]
    fn safe_browsing_checker_matches_the_go_result() {
        let engine = FilterEngine::new(Vec::new(), Vec::new())
            .unwrap()
            .with_checkers(Some(Arc::new(FixedChecker(true))), None);
        let result = engine
            .check_host(
                "malware.test",
                1,
                &Settings {
                    filtering_enabled: true,
                    protection_enabled: true,
                    safe_browsing_enabled: true,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::FilteredSafeBrowsing);
        assert!(result.is_filtered);
        assert_eq!(result.rules[0].filter_list_id, -4);
        assert_eq!(result.rules[0].text, "adguard-malware-shavar");
    }

    #[test]
    fn parental_checker_matches_the_go_result() {
        let engine = FilterEngine::new(Vec::new(), Vec::new())
            .unwrap()
            .with_checkers(None, Some(Arc::new(FixedChecker(true))));
        let result = engine
            .check_host(
                "child.test",
                1,
                &Settings {
                    filtering_enabled: true,
                    protection_enabled: true,
                    parental_enabled: true,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::FilteredParental);
        assert!(result.is_filtered);
        assert_eq!(result.rules[0].filter_list_id, -3);
        assert_eq!(result.rules[0].text, "parental CATEGORY_BLACKLISTED");
    }

    #[test]
    fn safe_browsing_is_independent_from_rule_filtering_toggle() {
        let engine = FilterEngine::new(Vec::new(), Vec::new())
            .unwrap()
            .with_checkers(Some(Arc::new(FixedChecker(true))), None);
        let result = engine
            .check_host(
                "malware.test",
                1,
                &Settings {
                    filtering_enabled: false,
                    protection_enabled: true,
                    safe_browsing_enabled: true,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::FilteredSafeBrowsing);
    }

    #[test]
    fn blocked_service_result_and_pause_state_match_go() {
        let service = BlockedService {
            name: "youtube".into(),
            rules: b"||youtube.com^\n".to_vec(),
            schedule: None,
        };
        let engine = FilterEngine::new(Vec::new(), Vec::new())
            .unwrap()
            .with_blocked_services(vec![service])
            .unwrap();
        let result = engine
            .check_host(
                "youtube.com",
                1,
                &Settings {
                    filtering_enabled: true,
                    protection_enabled: true,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::FilteredBlockedService);
        assert!(result.is_filtered);
        assert_eq!(result.service_name.as_deref(), Some("youtube"));
        assert_eq!(result.rules[0].filter_list_id, -2);
        assert_eq!(result.rules[0].text, "||youtube.com^");

        let paused = FilterEngine::new(Vec::new(), Vec::new())
            .unwrap()
            .with_blocked_services(vec![BlockedService {
                name: "youtube".into(),
                rules: b"||youtube.com^\n".to_vec(),
                schedule: Some(agh_json::schedule::Weekly::full()),
            }])
            .unwrap();
        assert_eq!(
            paused
                .check_host(
                    "youtube.com",
                    1,
                    &Settings {
                        filtering_enabled: true,
                        protection_enabled: true,
                        ..Settings::default()
                    },
                )
                .unwrap()
                .reason,
            Reason::NotFilteredNotFound
        );
    }

    #[test]
    fn hosts_container_precedes_filter_lists() {
        let engine = FilterEngine::new(Vec::new(), vec![list(106, "||etc-host.example^\n")])
            .unwrap()
            .with_hosts(vec![HostsEntry {
                ip: "192.0.2.33".into(),
                host: "etc-host.example".into(),
            }]);
        let result = engine
            .check_host(
                "etc-host.example",
                1,
                &Settings {
                    filtering_enabled: true,
                    protection_enabled: true,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::RewrittenAutoHosts);
        assert_eq!(result.rules[0].filter_list_id, -1);
        assert_eq!(result.rules[0].text, "192.0.2.33 etc-host.example");
        assert_eq!(
            result.dns_rewrite.as_ref().unwrap().response[&1]
                .as_ref()
                .unwrap(),
            &["192.0.2.33"]
        );
    }

    #[test]
    fn hosts_container_matches_families_ptr_and_deduplicates() {
        let engine = FilterEngine::new(Vec::new(), Vec::new())
            .unwrap()
            .with_hosts(vec![
                HostsEntry {
                    ip: "1.2.3.4".into(),
                    host: "v4.host.example".into(),
                },
                HostsEntry {
                    ip: "::1".into(),
                    host: "v6.host.example".into(),
                },
                HostsEntry {
                    ip: "::ffff:1.2.3.4".into(),
                    host: "mapped.host.example".into(),
                },
                HostsEntry {
                    ip: "4.3.2.1".into(),
                    host: "v4.host.with-dup".into(),
                },
                HostsEntry {
                    ip: "4.3.2.1".into(),
                    host: "v4.host.with-dup".into(),
                },
            ]);
        let settings = Settings {
            filtering_enabled: true,
            ..Settings::default()
        };

        let v4 = engine.check_host("v4.host.example", 1, &settings).unwrap();
        assert_eq!(
            v4.dns_rewrite.as_ref().unwrap().response[&1]
                .as_ref()
                .unwrap(),
            &["1.2.3.4"]
        );

        let v4_mismatch = engine.check_host("v4.host.example", 28, &settings).unwrap();
        assert_eq!(v4_mismatch.rules.len(), 1);
        assert!(v4_mismatch.dns_rewrite.as_ref().unwrap().response[&28].is_none());

        let v6 = engine.check_host("v6.host.example", 28, &settings).unwrap();
        assert_eq!(
            v6.dns_rewrite.as_ref().unwrap().response[&28]
                .as_ref()
                .unwrap(),
            &["::1"]
        );
        let v6_mismatch = engine.check_host("v6.host.example", 1, &settings).unwrap();
        assert_eq!(v6_mismatch.rules.len(), 1);
        assert!(v6_mismatch.dns_rewrite.as_ref().unwrap().response[&1].is_none());

        let mapped = engine
            .check_host("mapped.host.example", 28, &settings)
            .unwrap();
        assert_eq!(
            mapped.dns_rewrite.as_ref().unwrap().response[&28]
                .as_ref()
                .unwrap()
                .as_slice(),
            &["::ffff:1.2.3.4".to_owned()]
        );

        let ptr = engine
            .check_host("4.3.2.1.in-addr.arpa", 12, &settings)
            .unwrap();
        assert_eq!(
            ptr.dns_rewrite.as_ref().unwrap().response[&12]
                .as_ref()
                .unwrap()
                .as_slice(),
            &["v4.host.example".to_owned()]
        );

        let mapped_ptr = "4.0.3.0.2.0.1.0.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa";
        assert_eq!(
            reverse_address(mapped_ptr),
            "::ffff:1.2.3.4".parse::<IpAddr>().ok()
        );
        let ptr_mapped = engine.check_host(mapped_ptr, 12, &settings).unwrap();
        assert_eq!(
            ptr_mapped.dns_rewrite.as_ref().unwrap().response[&12]
                .as_ref()
                .unwrap()
                .as_slice(),
            &["mapped.host.example".to_owned()]
        );

        let duplicate = engine.check_host("v4.host.with-dup", 1, &settings).unwrap();
        assert_eq!(duplicate.rules.len(), 1);
        assert_eq!(
            duplicate.dns_rewrite.as_ref().unwrap().response[&1]
                .as_ref()
                .unwrap()
                .as_slice(),
            &["4.3.2.1".to_owned()]
        );

        for (host, rr_type) in [
            ("not-present.example", 1),
            ("not-present.example", 28),
            ("4.3.2.2.in-addr.arpa", 12),
            ("4.3.2.1.ip6.arpa", 12),
            ("v4.host.example", 5),
        ] {
            assert_eq!(
                engine.check_host(host, rr_type, &settings).unwrap().reason,
                Reason::NotFilteredNotFound,
                "unexpected hosts result for {host} type {rr_type}"
            );
        }
    }

    #[test]
    fn safe_search_rewrites_google_when_rule_filtering_is_disabled() {
        let engine = FilterEngine::new(Vec::new(), Vec::new())
            .unwrap()
            .with_safe_search(Some(Arc::new(FixedSafeSearch(Some(
                "forcesafesearch.google.com".into(),
            )))));
        let result = engine
            .check_host(
                "www.google.com",
                1,
                &Settings {
                    filtering_enabled: false,
                    protection_enabled: true,
                    safe_search_enabled: true,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::FilteredSafeSearch);
        assert!(result.is_filtered);
        assert_eq!(
            result.canon_name.as_deref(),
            Some("forcesafesearch.google.com")
        );
    }

    #[test]
    fn custom_safe_search_result_preserves_ip_list() {
        let engine = FilterEngine::new(Vec::new(), Vec::new())
            .unwrap()
            .with_safe_search(Some(Arc::new(FixedCustomSafeSearch)));
        let result = engine
            .check_host(
                "custom-search.example",
                1,
                &Settings {
                    protection_enabled: true,
                    safe_search_enabled: true,
                    ..Settings::default()
                },
            )
            .unwrap();

        assert_eq!(result.reason, Reason::FilteredSafeSearch);
        assert_eq!(result.ip_list, ["192.0.2.1"]);
    }

    #[test]
    fn built_in_safe_search_rules_match_go_providers() {
        let safe_search = RulesSafeSearch::new(SafeSearchConfig {
            enabled: true,
            bing: true,
            duckduckgo: true,
            ecosia: true,
            google: true,
            pixabay: true,
            yandex: true,
            youtube: true,
        })
        .unwrap();

        let google = safe_search.check("www.google.co.in", 1).unwrap().unwrap();
        assert_eq!(
            google.canon_name.as_deref(),
            Some("forcesafesearch.google.com")
        );
        assert!(google.rules.is_empty());

        let yandex = safe_search.check("YANDEX.ru", 1).unwrap().unwrap();
        assert!(yandex.ip_list.is_empty());
        assert_eq!(yandex.rules.len(), 1);
        assert_eq!(yandex.rules[0].filter_list_id, -5);
        assert_eq!(yandex.rules[0].ip.as_deref(), Some("213.180.193.56"));

        let yandex_aaaa = safe_search.check("yandex.ru", 28).unwrap().unwrap();
        assert!(yandex_aaaa.ip_list.is_empty());
        assert!(yandex_aaaa.rules.is_empty());

        let duckduckgo = safe_search
            .check("www.duckduckgo.com", 28)
            .unwrap()
            .unwrap();
        assert_eq!(
            duckduckgo.canon_name.as_deref(),
            Some("safe.duckduckgo.com")
        );

        for (host, canon_name) in [
            ("www.bing.com", "strict.bing.com"),
            ("www.ecosia.org", "strict-safe-search.ecosia.org"),
            ("pixabay.com", "safesearch.pixabay.com"),
            ("www.youtube.com", "restrictmoderate.youtube.com"),
        ] {
            let result = safe_search.check(host, 1).unwrap();
            assert!(result.is_some(), "no Safe Search result for {host}");
            let Some(result) = result else {
                continue;
            };
            assert_eq!(result.canon_name.as_deref(), Some(canon_name), "{host}");
        }

        assert!(safe_search.check("www.google.com", 15).unwrap().is_none());

        let google_only = RulesSafeSearch::new(SafeSearchConfig {
            enabled: true,
            google: true,
            ..SafeSearchConfig::default()
        })
        .unwrap();
        assert!(google_only.check("yandex.ru", 1).unwrap().is_none());

        let disabled = RulesSafeSearch::new(SafeSearchConfig::default()).unwrap();
        assert!(disabled.check("www.google.com", 1).unwrap().is_none());
    }
}
