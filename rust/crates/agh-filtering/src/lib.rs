//! Filtering of DNS requests, a port of `internal/filtering`: rule lists,
//! rewrites, blocked services, safe search, safe browsing, and parental control.
//!
//! [`DnsFilter`] is the entry point.  The DNS pipeline takes the settings of a
//! request with [`DnsFilter::settings`] and
//! [`DnsFilter::apply_additional_filtering`] and checks hosts with
//! [`DnsFilter::check_host`].

pub mod blocked;
mod catalogue;
mod dnsfilter;
mod download;
mod fsutil;
mod gosort;
pub mod hashprefix;
pub mod hosts;
pub mod http;
mod lists;
mod manage;
mod reason;
mod result;
pub mod rewrite;
mod rewrites;
pub mod rulelist;
pub mod safesearch;
// The public suffixes of `agh-urlfilter`, which doesn't export them.
#[path = "../../agh-urlfilter/src/suffix.rs"]
mod suffix;

pub use blocked::{
    BlockedServices, Service, ServiceEntry, all_services, service_entry, service_groups,
};
pub use dnsfilter::{
    ApplyClientFiltering, BlockingMode, Config, DnsFilter, Settings, apply_service_list,
};
pub use lists::{FilterYaml, FilteringStatus, ListError};
pub use reason::Reason;
pub use result::{DnsRewriteResult, FilterResult, ResultRule, list_id};
pub use rewrites::LegacyRewrite;
