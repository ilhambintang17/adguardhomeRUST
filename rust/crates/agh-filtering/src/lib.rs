//! Runtime DNS filtering behavior from `internal/filtering`.

use agh_base::netip::Addr;
use agh_urlfilter::{DnsEngine, DnsRequest, RewriteValue, RuleList};
use std::net::IpAddr;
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
    /// Text-form record values grouped by DNS record type.
    pub response: std::collections::BTreeMap<u16, Vec<String>>,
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
        if settings.filtering_enabled
            && let Some(result) = self.match_legacy_rewrite(&hostname, rr_type)
        {
            return Ok(result);
        }
        if let Some(result) = self.match_hosts(&hostname, rr_type) {
            return Ok(result);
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
                canon_name: rewrite.canon_name,
                ip_list: rewrite.ip_list,
                ..Result::default()
            });
        }

        Ok(Result::default())
    }

    fn match_legacy_rewrite(&self, host: &str, rr_type: u16) -> Option<Result> {
        for rewrite in self.rewrites.iter().filter(|rewrite| rewrite.enabled) {
            if !domain_matches(&rewrite.domain, host) {
                continue;
            }

            if rewrite.answer == "A" || rewrite.answer == "AAAA" {
                continue;
            }

            let result = match rewrite.answer.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) if rr_type == 1 => Result {
                    reason: Reason::Rewritten,
                    ip_list: vec![ip.to_string()],
                    ..Result::default()
                },
                Ok(IpAddr::V6(ip)) if rr_type == 28 => Result {
                    reason: Reason::Rewritten,
                    ip_list: vec![ip.to_string()],
                    ..Result::default()
                },
                Ok(_) => continue,
                Err(_) if rr_type == 5 => Result {
                    reason: Reason::Rewritten,
                    canon_name: Some(rewrite.answer.clone()),
                    ..Result::default()
                },
                Err(_) => continue,
            };

            return Some(result);
        }

        None
    }

    fn match_hosts(&self, host: &str, rr_type: u16) -> Option<Result> {
        for entry in &self.etc_hosts {
            if !entry.host.eq_ignore_ascii_case(host) {
                continue;
            }
            let Ok(ip) = entry.ip.parse::<IpAddr>() else {
                continue;
            };
            let rr_type = match ip {
                IpAddr::V4(_) if rr_type == 1 => 1,
                IpAddr::V6(_) if rr_type == 28 => 28,
                _ => continue,
            };
            return Some(Result {
                reason: Reason::RewrittenAutoHosts,
                rules: vec![ResultRule {
                    text: format!("{} {}", ip, entry.host),
                    filter_list_id: -1,
                    ip: None,
                }],
                dns_rewrite: Some(DnsRewriteResult {
                    rcode: 0,
                    response: [(rr_type, vec![ip.to_string()])].into_iter().collect(),
                }),
                ..Result::default()
            });
        }
        None
    }
}

fn domain_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return pattern == host;
    };

    host.len() > suffix.len()
        && host.ends_with(suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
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
            .or_default()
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
        let hosts = match rr_type {
            1 => &matched.host_rules_v4,
            28 => &matched.host_rules_v6,
            _ => &matched.host_rules_v4,
        };
        for host in hosts {
            rules.push(ResultRule {
                text: String::from_utf8_lossy(host.text).into_owned(),
                filter_list_id: host.list_id as i64,
                ip: Some(host.ip.to_string()),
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
        assert_eq!(rewrite.response[&1], ["192.0.2.77"]);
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
            result.dns_rewrite.as_ref().unwrap().response[&1],
            ["192.0.2.33"]
        );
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
}
