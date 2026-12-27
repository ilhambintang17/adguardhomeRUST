//! Narrow traits for the parts of AdGuard Home the pipeline uses.  Each one
//! follows the Go interface or the methods of the Go type it stands for; the
//! owning crates implement them.

use std::any::Any;
use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agh_dnsmsg::Msg;
use agh_dnsproxy::CustomUpstreamConfig;
pub use agh_urlfilter::RewriteValue;

/// `filtering.Reason`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Reason {
    #[default]
    NotFilteredNotFound,
    NotFilteredAllowList,
    NotFilteredError,
    FilteredBlockList,
    FilteredSafeBrowsing,
    FilteredParental,
    FilteredInvalid,
    FilteredSafeSearch,
    FilteredBlockedService,
    Rewritten,
    RewrittenAutoHosts,
    RewrittenRule,
}

impl Reason {
    /// The text of `Reason.String`.
    pub fn name(self) -> &'static str {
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
}

/// `filtering.ResultRule`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResultRule {
    pub text: Vec<u8>,
    pub ip: Option<IpAddr>,
    pub filter_list_id: i64,
}

/// `filtering.DNSRewriteResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsRewriteResult {
    pub rcode: u16,
    /// Values by record type.  `None` is Go's nil map.
    pub response: Option<BTreeMap<u16, Vec<RewriteValue>>>,
}

/// `filtering.Result`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterResult {
    pub dns_rewrite: Option<DnsRewriteResult>,
    pub canon_name: Vec<u8>,
    pub service_name: String,
    pub ip_list: Vec<IpAddr>,
    pub rules: Vec<ResultRule>,
    pub reason: Reason,
    pub is_filtered: bool,
}

/// `filtering.Settings`, the parts the pipeline reads or changes.
#[derive(Clone, Default)]
pub struct Settings {
    pub protection_enabled: bool,
    pub filtering_enabled: bool,
    pub safe_search_enabled: bool,
    pub safe_browsing_enabled: bool,
    pub parental_enabled: bool,
    pub client_name: String,
    pub client_ip: Option<IpAddr>,
    pub client_tags: Vec<String>,
    /// `ServicesRules`, opaque to the pipeline, which only drops it.
    pub services_rules: Option<Arc<dyn Any + Send + Sync>>,
    /// Anything else the filter needs back, such as the client's safe search.
    pub extra: Option<Arc<dyn Any + Send + Sync>>,
}

/// `filtering.BlockingMode` with the custom addresses of `DNSFilter.BlockingMode`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum BlockingMode {
    #[default]
    Default,
    Refused,
    NxDomain,
    NullIp,
    CustomIp {
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
    },
}

/// The answer of [`Filtering::check_host`].
pub type CheckFuture<'a> = Pin<Box<dyn Future<Output = Result<FilterResult, String>> + Send + 'a>>;

/// The methods of `filtering.DNSFilter` the DNS server calls.
pub trait Filtering: Send + Sync {
    /// `Settings`.
    fn settings(&self) -> Settings;
    /// `ApplyAdditionalFiltering`.
    fn apply_additional_filtering(&self, client_ip: IpAddr, client_id: &str, setts: &mut Settings);
    /// `CheckHost`; `host` has no trailing dot.  It may wait for the safe
    /// browsing and parental control lookups.
    fn check_host<'a>(&'a self, host: &'a [u8], qtype: u16, setts: &'a Settings)
    -> CheckFuture<'a>;
    /// `CheckHostRules`.
    fn check_host_rules(
        &self,
        host: &[u8],
        qtype: u16,
        setts: &Settings,
    ) -> Result<FilterResult, String>;
    /// `BlockingMode`.
    fn blocking_mode(&self) -> BlockingMode;
    /// `BlockedResponseTTL`.
    fn blocked_response_ttl(&self) -> u32;
    /// `SafeBrowsingBlockHost`.
    fn safe_browsing_block_host(&self) -> String;
    /// `ParentalBlockHost`.
    fn parental_block_host(&self) -> String;
    /// `ProtectionStatus`.
    fn protection_status(&self) -> (bool, Option<SystemTime>);
    /// Called on every query once a pause of the protection is over, until the
    /// status changes.  It must enable the protection and save the
    /// configuration without blocking.
    fn resume_protection(&self);
}

/// `dnsforward.DHCP`.
pub trait Dhcp: Send + Sync {
    fn enabled(&self) -> bool;
    fn host_by_ip(&self, ip: IpAddr) -> Option<String>;
    fn ip_by_host(&self, host: &[u8]) -> Option<IpAddr>;
}

/// The own upstreams of a client.
#[derive(Clone)]
pub struct CustomUpstream {
    pub config: Arc<CustomUpstreamConfig>,
    /// Whether `config` has a cache, which decides what the proxy adds to the
    /// request.
    pub cache_enabled: bool,
}

/// `dnsforward.ClientsContainer`, the per-query part.
pub trait Clients: Send + Sync {
    fn custom_upstream(&self, client_id: &str, client_ip: IpAddr) -> Option<CustomUpstream>;
}

/// `client.AddressProcessor`.
pub trait AddrProcessor: Send + Sync {
    fn process(&self, ip: IpAddr);
}

/// `ipset.Manager`.
pub trait Ipset: Send + Sync {
    /// Returns the number of entries added.
    fn add(&self, host: &[u8], ip4: &[Ipv4Addr], ip6: &[Ipv6Addr]) -> Result<usize, String>;
}

/// `querylog.ClientProto`; the empty one is plain DNS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ClientProto {
    #[default]
    Plain,
    Doh,
    Doq,
    Dot,
    DnsCrypt,
}

impl ClientProto {
    pub fn name(self) -> &'static str {
        match self {
            Self::Plain => "",
            Self::Doh => "doh",
            Self::Doq => "doq",
            Self::Dot => "dot",
            Self::DnsCrypt => "dnscrypt",
        }
    }
}

/// `querylog.AddParams`.
pub struct QueryLogEntry<'a> {
    pub question: &'a Msg,
    /// The address and source prefix of EDNS Client Subnet.
    pub req_ecs: Option<(IpAddr, u8)>,
    pub answer: Option<&'a Msg>,
    pub orig_answer: Option<&'a Msg>,
    pub result: &'a FilterResult,
    pub client_id: &'a str,
    pub client_ip: IpAddr,
    pub client_proto: ClientProto,
    pub upstream: &'a str,
    pub elapsed: Duration,
    pub cached: bool,
    pub authenticated_data: bool,
}

/// `querylog.QueryLog`, the recording part.
pub trait QueryLog: Send + Sync {
    fn should_log(&self, host: &[u8], qtype: u16, qclass: u16, ids: &[&str]) -> bool;
    fn add(&self, entry: QueryLogEntry<'_>);
}

/// `stats.Result`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum StatsResult {
    #[default]
    NotFiltered,
    Filtered,
    SafeBrowsing,
    SafeSearch,
    Parental,
}

/// The part of `proxy.UpstreamStatistics` the statistics use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamStat {
    pub address: String,
    pub duration: Duration,
    pub cached: bool,
    /// The lookup returned an error; the statistics skip it.
    pub failed: bool,
}

/// `stats.Entry`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatsEntry {
    pub client: String,
    pub domain: Vec<u8>,
    pub upstream_stats: Vec<UpstreamStat>,
    pub result: StatsResult,
    pub processing_time: Duration,
}

/// `stats.Interface`, the recording part.
pub trait Stats: Send + Sync {
    fn should_count(&self, host: &[u8], qtype: u16, qclass: u16, ids: &[&str]) -> bool;
    fn update(&self, entry: StatsEntry);
}
