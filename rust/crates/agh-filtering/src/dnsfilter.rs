//! `filtering.DNSFilter`: the settings of requests and the checks of hosts,
//! `internal/filtering/{filtering,blocked,safesearch}.go`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::SystemTime;

use agh_base::lower::to_lower;
use agh_base::netip::Addr;
use agh_os::log::{Level, Logger};
use agh_urlfilter::{DnsEngine, DnsRequest, DnsResult, HostRule, RewriteValue, RuleList};
use arc_swap::ArcSwap;
use parking_lot::{Mutex, RwLock};

use crate::blocked::{BlockedServices, ServiceEntry, service_entry};
use crate::hashprefix::Checker;
use crate::hosts::{self, HostsSource};
use crate::http::HttpClient;
use crate::lists::FilterYaml;
use crate::reason::Reason;
use crate::result::{DnsRewriteResult, FilterResult, ResultRule, list_id};
use crate::rewrites::{self, LegacyRewrite};
use crate::rulelist::{self, DEFAULT_MAX_RULE_LIST_SIZE, DefaultStorage};
use crate::safesearch::{SafeSearch, SafeSearchConfig};

/// Adds the settings of the client of a request, `ApplyClientFiltering`.  The
/// arguments are the ClientID and the address.
pub type ApplyClientFiltering = Arc<dyn Fn(&str, &Addr, &mut Settings) + Send + Sync>;

/// The filtering settings of one request, `filtering.Settings`.
#[derive(Clone, Default)]
pub struct Settings {
    pub client_name: String,
    pub client_ip: Addr,
    pub client_tags: Vec<String>,
    /// The rules of the blocked services of this request.
    pub services_rules: Vec<ServiceEntry>,
    /// The blocked services of the client, which replace the global ones.
    pub blocked_services: Option<BlockedServices>,
    pub protection_enabled: bool,
    pub filtering_enabled: bool,
    pub safe_search_enabled: bool,
    pub safe_browsing_enabled: bool,
    pub parental_enabled: bool,
    /// The Safe Search of the client, instead of the global one.
    pub client_safe_search: Option<Arc<dyn SafeSearch>>,
}

/// How blocked requests are answered, `filtering.BlockingMode`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BlockingMode {
    CustomIp,
    #[default]
    Default,
    NullIp,
    NxDomain,
    Refused,
}

impl BlockingMode {
    /// The name in the configuration and the API.
    pub const fn name(self) -> &'static str {
        match self {
            Self::CustomIp => "custom_ip",
            Self::Default => "default",
            Self::NullIp => "null_ip",
            Self::NxDomain => "nxdomain",
            Self::Refused => "refused",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::CustomIp,
            Self::Default,
            Self::NullIp,
            Self::NxDomain,
            Self::Refused,
        ]
        .into_iter()
        .find(|m| m.name() == name)
    }
}

/// The configuration of a [`DnsFilter`], `filtering.Config`.
pub struct Config {
    /// The data directory; lists are in its `filters` subdirectory.
    pub data_dir: PathBuf,
    pub filtering_enabled: bool,
    pub filters_update_interval_hours: u32,
    pub filters: Vec<FilterYaml>,
    pub whitelist_filters: Vec<FilterYaml>,
    pub user_rules: Vec<String>,
    /// Glob patterns of the local files that may be rule lists.
    pub safe_fs_patterns: Vec<String>,
    /// The maximum size of a downloaded list.
    pub max_http_size: u64,
    pub protection_enabled: bool,
    pub protection_disabled_until: Option<SystemTime>,
    pub blocking_mode: BlockingMode,
    pub blocking_ipv4: Addr,
    pub blocking_ipv6: Addr,
    pub blocked_response_ttl: u32,
    pub safe_browsing_enabled: bool,
    pub parental_enabled: bool,
    pub safe_browsing_block_host: String,
    pub parental_block_host: String,
    pub rewrites: Vec<LegacyRewrite>,
    pub rewrites_enabled: bool,
    pub blocked_services: Option<BlockedServices>,
    pub safe_search_conf: SafeSearchConfig,
    pub safe_search: Option<Arc<dyn SafeSearch>>,
    pub safe_browsing_checker: Option<Arc<dyn Checker>>,
    pub parental_checker: Option<Arc<dyn Checker>>,
    /// The hosts files, or `None` if they aren't used.
    pub etc_hosts: Option<Arc<dyn HostsSource>>,
    pub apply_client_filtering: Option<ApplyClientFiltering>,
    pub http_client: Arc<dyn HttpClient>,
    pub logger: Logger,
}

impl Config {
    /// A configuration with everything off.
    pub fn new(data_dir: impl Into<PathBuf>, http_client: Arc<dyn HttpClient>) -> Self {
        Self {
            data_dir: data_dir.into(),
            filtering_enabled: false,
            filters_update_interval_hours: 0,
            filters: Vec::new(),
            whitelist_filters: Vec::new(),
            user_rules: Vec::new(),
            safe_fs_patterns: Vec::new(),
            max_http_size: DEFAULT_MAX_RULE_LIST_SIZE,
            protection_enabled: false,
            protection_disabled_until: None,
            blocking_mode: BlockingMode::Default,
            blocking_ipv4: Addr::default(),
            blocking_ipv6: Addr::default(),
            blocked_response_ttl: 0,
            safe_browsing_enabled: false,
            parental_enabled: false,
            safe_browsing_block_host: String::new(),
            parental_block_host: String::new(),
            rewrites: Vec::new(),
            rewrites_enabled: false,
            blocked_services: None,
            safe_search_conf: SafeSearchConfig::default(),
            safe_search: None,
            safe_browsing_checker: None,
            parental_checker: None,
            etc_hosts: None,
            apply_client_filtering: None,
            http_client,
            logger: Logger::discard(),
        }
    }
}

/// The settings that the API changes at runtime.
pub(crate) struct Conf {
    pub(crate) protection_enabled: bool,
    pub(crate) protection_disabled_until: Option<SystemTime>,
    pub(crate) blocking_mode: BlockingMode,
    pub(crate) blocking_ipv4: Addr,
    pub(crate) blocking_ipv6: Addr,
    pub(crate) blocked_response_ttl: u32,
    pub(crate) safe_browsing_enabled: bool,
    pub(crate) parental_enabled: bool,
    pub(crate) safe_browsing_block_host: String,
    pub(crate) parental_block_host: String,
    pub(crate) rewrites: Vec<LegacyRewrite>,
    pub(crate) rewrites_enabled: bool,
    pub(crate) blocked_services: Option<BlockedServices>,
    pub(crate) safe_search_conf: SafeSearchConfig,
}

/// The filter lists of the configuration.
pub(crate) struct Lists {
    pub(crate) filtering_enabled: bool,
    pub(crate) interval_hours: u32,
    pub(crate) filters: Vec<FilterYaml>,
    pub(crate) whitelist: Vec<FilterYaml>,
    pub(crate) user_rules: Vec<String>,
}

/// The matching engines.
#[derive(Default)]
pub(crate) struct Engines {
    pub(crate) block: Option<DnsEngine>,
    pub(crate) allow: Option<DnsEngine>,
}

/// Matches hostnames and DNS requests against filtering rules.
pub struct DnsFilter {
    pub(crate) data_dir: PathBuf,
    pub(crate) safe_fs_patterns: Vec<String>,
    pub(crate) max_http_size: u64,
    pub(crate) http_client: Arc<dyn HttpClient>,
    pub(crate) conf: RwLock<Conf>,
    pub(crate) lists: RwLock<Lists>,
    pub(crate) engines: Arc<ArcSwap<Engines>>,
    /// Orders engine build requests and publication so an older build cannot
    /// replace a newer snapshot.
    pub(crate) build_generation: Arc<Mutex<u64>>,
    /// Whether filtering is on, which is set when the lists are enabled.
    pub(crate) enabled: AtomicBool,
    pub(crate) next_id: AtomicU64,
    pub(crate) storage: Option<DefaultStorage>,
    safe_search: Option<Arc<dyn SafeSearch>>,
    safe_browsing: Option<Arc<dyn Checker>>,
    parental: Option<Arc<dyn Checker>>,
    etc_hosts: Option<Arc<dyn HostsSource>>,
    apply_client_filtering: Option<ApplyClientFiltering>,
    /// Rejects a second refresh while one is running.
    pub(crate) refresh_lock: tokio::sync::Mutex<()>,
    /// Held by a refresh and by `set_url`, which both replace list files.
    pub(crate) files_lock: tokio::sync::Mutex<()>,
    /// Serializes the changes of the set of lists.
    pub(crate) edit_lock: tokio::sync::Mutex<()>,
    /// The lists that wait for the updates loop to build the engines.
    pub(crate) pending: Mutex<Option<PendingLists>>,
    pub(crate) pending_ready: tokio::sync::Notify,
    pub(crate) stopped: tokio::sync::Notify,
    logger: Logger,
}

/// The sources of the engines.
pub(crate) struct PendingLists {
    pub(crate) generation: u64,
    pub(crate) block: Vec<ListSource>,
    pub(crate) allow: Vec<ListSource>,
}

/// One list of an engine, `filtering.Filter`.
pub(crate) struct ListSource {
    pub(crate) id: u64,
    pub(crate) data: ListData,
}

pub(crate) enum ListData {
    Bytes(Vec<u8>),
    File(PathBuf),
}

fn annotate(err: impl std::fmt::Display) -> agh_base::Error {
    agh_base::Error::msg(format!("filtering: {err}"))
}

impl DnsFilter {
    /// `filtering.New`.  The engines are empty until
    /// [`DnsFilter::enable_filters`].
    pub fn new(mut conf: Config) -> Result<Self, agh_base::Error> {
        for (i, p) in conf.safe_fs_patterns.iter().enumerate() {
            agh_os::glob::match_pattern(p, "test").map_err(|err| {
                agh_base::Error::msg(format!("safe_fs_patterns: at index {i}: {err}"))
            })?;
        }

        for (i, r) in conf.rewrites.iter_mut().enumerate() {
            r.normalize()
                .map_err(|err| annotate(format!("rewrites: preparing: at index {i}: {err}")))?;
        }

        if let Some(services) = &mut conf.blocked_services {
            // Unknown services are dropped before the validation.
            services.filter_unknown_ids();
            services
                .validate()
                .map_err(|err| annotate(format!("initializing blocked services: {err}")))?;
        }

        let dir = conf.data_dir.join("filters");
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700)
            .create(&dir)
            .map_err(|err| {
                annotate(format!(
                    "making filtering directory: {}",
                    agh_os::errno::PathError::new("mkdir", &dir, err)
                ))
            })?;

        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut filter = Self {
            data_dir: conf.data_dir,
            safe_fs_patterns: conf.safe_fs_patterns,
            max_http_size: conf.max_http_size,
            http_client: conf.http_client,
            conf: RwLock::new(Conf {
                protection_enabled: conf.protection_enabled,
                protection_disabled_until: conf.protection_disabled_until,
                blocking_mode: conf.blocking_mode,
                blocking_ipv4: conf.blocking_ipv4,
                blocking_ipv6: conf.blocking_ipv6,
                blocked_response_ttl: conf.blocked_response_ttl,
                safe_browsing_enabled: conf.safe_browsing_enabled,
                parental_enabled: conf.parental_enabled,
                safe_browsing_block_host: conf.safe_browsing_block_host,
                parental_block_host: conf.parental_block_host,
                rewrites: conf.rewrites,
                rewrites_enabled: conf.rewrites_enabled,
                blocked_services: conf.blocked_services,
                safe_search_conf: conf.safe_search_conf,
            }),
            lists: RwLock::new(Lists {
                filtering_enabled: conf.filtering_enabled,
                interval_hours: conf.filters_update_interval_hours,
                filters: conf.filters,
                whitelist: conf.whitelist_filters,
                user_rules: conf.user_rules,
            }),
            engines: Arc::default(),
            build_generation: Arc::default(),
            enabled: AtomicBool::new(false),
            next_id: AtomicU64::new(now),
            storage: None,
            safe_search: conf.safe_search,
            safe_browsing: conf.safe_browsing_checker,
            parental: conf.parental_checker,
            etc_hosts: conf.etc_hosts,
            apply_client_filtering: conf.apply_client_filtering,
            refresh_lock: tokio::sync::Mutex::new(()),
            files_lock: tokio::sync::Mutex::new(()),
            edit_lock: tokio::sync::Mutex::new(()),
            pending: Mutex::new(None),
            pending_ready: tokio::sync::Notify::new(),
            stopped: tokio::sync::Notify::new(),
            logger: conf.logger,
        };

        filter.init_lists()?;
        filter.storage = filter.new_storage()?;

        Ok(filter)
    }

    /// The new rule-list storage, only with the environment variable.
    fn new_storage(&self) -> Result<Option<DefaultStorage>, agh_base::Error> {
        let on = std::env::var("ADGUARD_HOME_RULELIST_STORAGE")
            .is_ok_and(|v| matches!(v.as_str(), "1" | "t" | "T" | "TRUE" | "true" | "True"));
        if !on {
            return Ok(None);
        }

        let lists = self.lists.read();
        let convert = |flts: &[FilterYaml]| -> Vec<rulelist::Filter> {
            flts.iter()
                .filter_map(|f| f.to_rule_list(&self.safe_fs_patterns).ok())
                .collect()
        };
        let storage = DefaultStorage::new(rulelist::DefaultStorageConfig {
            client: Arc::clone(&self.http_client),
            cache_dir: self.data_dir.join("filters"),
            allow_filters: convert(&lists.whitelist),
            block_filters: convert(&lists.filters),
            custom_rules: lists.user_rules.clone(),
            max_size: self.max_http_size,
        })
        .map_err(|err| annotate(format!("creating rule-list storage: {err}")))?;

        Ok(Some(storage))
    }

    pub(crate) fn log(&self, level: Level, msg: impl AsRef<str>) {
        self.logger.log(level, msg.as_ref(), &[]);
    }

    pub(crate) fn new_list_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
    }

    /// Returns the next engine build generation.
    pub(crate) fn next_engine_generation(&self) -> u64 {
        let mut generation = self.build_generation.lock();
        *generation = generation.wrapping_add(1);

        *generation
    }

    /// Builds the engines from the sources.  Missing files are skipped.
    pub(crate) fn init_filtering(&self, pending: PendingLists) -> Result<(), agh_base::Error> {
        Self::build_and_install(pending, &self.build_generation, &self.engines)
    }

    /// Builds the engines and publishes them if no newer build was requested.
    /// It doesn't borrow the filter, so it can run on a blocking thread.
    pub(crate) fn build_and_install(
        pending: PendingLists,
        latest: &Mutex<u64>,
        published: &ArcSwap<Engines>,
    ) -> Result<(), agh_base::Error> {
        let generation = pending.generation;
        let engines = Self::build_engines(pending)?;
        let latest = latest.lock();
        if *latest == generation {
            published.store(Arc::new(engines));
        }

        Ok(())
    }

    /// Builds the engines from a snapshot without accessing `self`.
    pub(crate) fn build_engines(pending: PendingLists) -> Result<Engines, agh_base::Error> {
        let build = |sources: Vec<ListSource>| -> Result<DnsEngine, agh_base::Error> {
            let mut lists = Vec::with_capacity(sources.len());
            for source in sources {
                let data = match source.data {
                    ListData::Bytes(data) if data.is_empty() => continue,
                    ListData::Bytes(data) => data,
                    ListData::File(path) => match std::fs::read(&path) {
                        Ok(data) => data,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(err) => {
                            return Err(agh_base::Error::msg(format!(
                                "creating file rule list with {}: {}",
                                agh_base::quote::quote(path.as_os_str().as_encoded_bytes()),
                                agh_os::errno::PathError::new("open", &path, err),
                            )));
                        }
                    },
                };
                lists.push(RuleList::new(source.id, data));
            }

            DnsEngine::new(lists)
                .map_err(|err| agh_base::Error::msg(format!("creating rule storage: {err}")))
        };

        Ok(Engines {
            block: Some(build(pending.block)?),
            allow: Some(build(pending.allow)?),
        })
    }

    /// The global settings of a request.  The protection flag is set by the
    /// caller.
    pub fn settings(&self) -> Settings {
        let conf = self.conf.read();

        Settings {
            filtering_enabled: self.enabled.load(Ordering::SeqCst),
            safe_search_enabled: conf.safe_search_conf.enabled,
            safe_browsing_enabled: conf.safe_browsing_enabled,
            parental_enabled: conf.parental_enabled,
            ..Settings::default()
        }
    }

    pub(crate) fn safe_search(&self) -> Option<&Arc<dyn SafeSearch>> {
        self.safe_search.as_ref()
    }

    /// `SetEnabled`: the filtering flag of [`DnsFilter::settings`].
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
    }

    /// Applies the global blocked services, `ApplyBlockedServices`.
    pub fn apply_blocked_services(&self, setts: &mut Settings) {
        let conf = self.conf.read();
        setts.services_rules.clear();
        if let Some(services) = &conf.blocked_services
            && !services.schedule.contains(SystemTime::now())
        {
            apply_service_list(setts, &services.ids);
        }
    }

    /// Adds the blocked services and the settings of the client,
    /// `ApplyAdditionalFiltering`.
    pub fn apply_additional_filtering(&self, addr: &Addr, client_id: &str, setts: &mut Settings) {
        setts.client_ip = addr.clone();

        self.apply_blocked_services(setts);
        if let Some(apply) = &self.apply_client_filtering {
            apply(client_id, addr, setts);
        }
        if let Some(services) = setts.blocked_services.take() {
            setts.services_rules.clear();
            if !services.schedule.contains(SystemTime::now()) {
                apply_service_list(setts, &services.ids);
            }
            setts.blocked_services = Some(services);
        }
    }

    /// Matches the host against the filtering rules only, `CheckHostRules`.
    pub fn check_host_rules(&self, host: &str, qtype: u16, setts: &Settings) -> FilterResult {
        self.match_rules(&to_lower(host), qtype, setts)
    }

    /// `CheckHost`: legacy rewrites, then hosts files, filtering rules, blocked
    /// services, safe browsing, parental control, and safe search.
    pub async fn check_host(
        &self,
        host: &str,
        qtype: u16,
        setts: &Settings,
    ) -> Result<FilterResult, agh_base::Error> {
        // Clients sometimes resolve ".", the root.
        if host.is_empty() {
            return Ok(FilterResult::default());
        }
        let host = to_lower(host);
        let host = host.as_ref();

        if setts.filtering_enabled {
            let conf = self.conf.read();
            if conf.rewrites_enabled {
                let res = rewrites::process(&conf.rewrites, host, qtype);
                if res.reason == Reason::Rewritten {
                    return Ok(res);
                }
            }
        }

        if setts.filtering_enabled
            && let Some(source) = &self.etc_hosts
        {
            let res = hosts::match_hosts(source.as_ref(), host, qtype);
            if res.reason.matched() {
                return Ok(res);
            }
        }

        let res = self.match_rules(host, qtype, setts);
        if res.reason.matched() {
            return Ok(res);
        }

        let res = match_services(host, setts);
        if res.reason.matched() {
            return Ok(res);
        }

        if !setts.protection_enabled {
            return Ok(FilterResult::default());
        }

        if setts.safe_browsing_enabled
            && let Some(checker) = &self.safe_browsing
            && checker
                .check(host)
                .await
                .map_err(|err| agh_base::Error::msg(format!("safe browsing: {err}")))?
        {
            return Ok(blocked_by_hash(
                Reason::FilteredSafeBrowsing,
                list_id::SAFE_BROWSING,
                "adguard-malware-shavar",
            ));
        }
        if setts.parental_enabled
            && let Some(checker) = &self.parental
            && checker
                .check(host)
                .await
                .map_err(|err| agh_base::Error::msg(format!("parental: {err}")))?
        {
            return Ok(blocked_by_hash(
                Reason::FilteredParental,
                list_id::PARENTAL_CONTROL,
                "parental CATEGORY_BLACKLISTED",
            ));
        }
        if setts.safe_search_enabled
            && let Some(global) = &self.safe_search
        {
            let safe_search = setts.client_safe_search.as_ref().unwrap_or(global);
            let res = safe_search
                .check_host(host, qtype)
                .map_err(|err| agh_base::Error::msg(format!("safe search: {err}")))?;
            if res.reason.matched() {
                return Ok(res);
            }
        }

        Ok(FilterResult::default())
    }

    /// `matchHost`.
    fn match_rules(&self, host: &str, qtype: u16, setts: &Settings) -> FilterResult {
        if !setts.filtering_enabled {
            return FilterResult::default();
        }

        let mut tags: Vec<&[u8]> = setts.client_tags.iter().map(|t| t.as_bytes()).collect();
        tags.sort_unstable();
        tags.dedup();
        let identifiers = [setts.client_name.as_bytes()];
        let request = DnsRequest {
            hostname: host.as_bytes(),
            rr_type: qtype,
            client_tags: &tags,
            client_identifiers: &identifiers,
            client_ip: setts.client_ip.clone(),
            ..DnsRequest::default()
        };

        let engines = self.engines.load();
        if setts.protection_enabled
            && let Some(allow) = &engines.allow
        {
            let matched = allow.match_request(&request);
            if matched.matched() {
                return allow_result(&matched);
            }
        }

        let Some(block) = &engines.block else {
            return FilterResult::default();
        };
        let matched = block.match_request(&request);

        if let Some(res) = dns_rewrites(&matched, host) {
            return res;
        }
        if !matched.matched() || !setts.protection_enabled {
            return FilterResult::default();
        }

        block_result(&matched, qtype)
    }
}

/// `ApplyBlockedServicesList`: adds the rules of the known services.
pub fn apply_service_list(setts: &mut Settings, ids: &[String]) {
    setts
        .services_rules
        .extend(ids.iter().filter_map(|id| service_entry(id)));
}

/// `matchBlockedServicesRules`.
fn match_services(host: &str, setts: &Settings) -> FilterResult {
    if !setts.protection_enabled || setts.services_rules.is_empty() {
        return FilterResult::default();
    }

    let request = DnsRequest::new(host.as_bytes());
    for service in &setts.services_rules {
        for rule in service.rules {
            if rule.matches(&request) {
                return FilterResult {
                    reason: Reason::FilteredBlockedService,
                    is_filtered: true,
                    service_name: service.name.to_owned(),
                    rules: vec![ResultRule::new(rule.text(), rule.list_id())],
                    ..FilterResult::default()
                };
            }
        }
    }

    FilterResult::default()
}

fn blocked_by_hash(reason: Reason, filter_list_id: i64, text: &str) -> FilterResult {
    FilterResult {
        reason,
        is_filtered: true,
        rules: vec![ResultRule {
            text: text.to_owned(),
            ip: Addr::default(),
            filter_list_id,
        }],
        ..FilterResult::default()
    }
}

fn host_rules(rules: &[HostRule<'_>], include_ip: bool) -> Vec<ResultRule> {
    rules
        .iter()
        .map(|h| {
            let mut rule = ResultRule::new(h.text, h.list_id);
            if include_ip {
                rule.ip = h.ip.clone();
            }

            rule
        })
        .collect()
}

fn with_rules(rules: Vec<ResultRule>, reason: Reason) -> FilterResult {
    FilterResult {
        rules,
        reason,
        is_filtered: reason == Reason::FilteredBlockList,
        ..FilterResult::default()
    }
}

/// `matchHostProcessAllowList`.
fn allow_result(matched: &DnsResult<'_>) -> FilterResult {
    let rules = match matched.network_rule {
        Some(rule) => vec![ResultRule::from_network(rule)],
        None if !matched.host_rules_v4.is_empty() => host_rules(&matched.host_rules_v4, false),
        None => host_rules(&matched.host_rules_v6, false),
    };

    with_rules(rules, Reason::NotFilteredAllowList)
}

/// `matchHostProcessDNSResult`.
fn block_result(matched: &DnsResult<'_>, qtype: u16) -> FilterResult {
    if let Some(rule) = matched.network_rule {
        let reason = if rule.is_allow() {
            Reason::NotFilteredAllowList
        } else {
            Reason::FilteredBlockList
        };

        return with_rules(vec![ResultRule::from_network(rule)], reason);
    }

    let (v4, v6) = (&matched.host_rules_v4, &matched.host_rules_v6);
    let rules = if qtype == agh_dnsmsg::TYPE_A && !v4.is_empty() {
        host_rules(v4, true)
    } else if qtype == agh_dnsmsg::TYPE_AAAA && !v6.is_empty() {
        host_rules(v6, true)
    } else if !v4.is_empty() {
        host_rules(&v4[..1], false)
    } else if !v6.is_empty() {
        host_rules(&v6[..1], false)
    } else {
        return FilterResult::default();
    };

    with_rules(rules, Reason::FilteredBlockList)
}

/// `processDNSResultRewrites`, or `None` if nothing applies.
fn dns_rewrites(matched: &DnsResult<'_>, host: &str) -> Option<FilterResult> {
    let found = matched.dns_rewrites();
    if found.is_empty() {
        return None;
    }

    let mut response = DnsRewriteResult::default();
    let mut rules = Vec::new();
    for rule in found {
        let Some(rewrite) = rule.rewrite() else {
            continue;
        };
        if !rewrite.new_cname.is_empty() {
            // A CNAME has priority.  A rewrite of the host to itself lets the
            // other checks run.
            if &*rewrite.new_cname == host.as_bytes() {
                return None;
            }

            return Some(FilterResult {
                reason: Reason::RewrittenRule,
                rules: vec![ResultRule::from_network(rule)],
                canon_name: rewrite.new_cname.to_str_lossy().into_owned(),
                ..FilterResult::default()
            });
        }
        if rewrite.rcode != 0 {
            // Refusals and other codes have priority over records.
            return Some(FilterResult {
                reason: Reason::RewrittenRule,
                rules: vec![ResultRule::from_network(rule)],
                dns_rewrite_result: Some(DnsRewriteResult {
                    rcode: rewrite.rcode,
                    ..DnsRewriteResult::default()
                }),
                ..FilterResult::default()
            });
        }

        let value: RewriteValue = rewrite.value.clone();
        response
            .response
            .entry(rewrite.rr_type)
            .or_default()
            .push(value);
        rules.push(ResultRule::from_network(rule));
    }

    Some(FilterResult {
        reason: Reason::RewrittenRule,
        rules,
        dns_rewrite_result: Some(response),
        ..FilterResult::default()
    })
}
