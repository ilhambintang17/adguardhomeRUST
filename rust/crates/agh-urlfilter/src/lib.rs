//! The DNS rule engine of `github.com/AdguardTeam/urlfilter` 0.23.4.
//!
//! Input lists and DNS hostnames are bytes. Rule references borrow both the
//! original rule text and its parsed metadata from one immutable engine.

mod engine;
mod pattern;
mod regexp;
mod rewrite;
mod rule;
mod suffix;

pub use engine::{DnsEngine, DnsResult, HostRule, MatchedNetworkRule, RuleList};
pub use regexp::compile_regexp;
pub use rewrite::{DnsRewrite, RewriteValue};
pub use rule::NetworkRule;

use agh_base::netip::Addr;

/// DNS request metadata used by modifiers such as `client`, `ctag`, `dnstype`,
/// and `respgeo`. The hostname is passed through exactly as supplied.
#[derive(Clone, Debug, Default)]
pub struct DnsRequest<'a> {
    pub hostname: &'a [u8],
    pub rr_type: u16,
    pub client_ip: Addr,
    pub client_tags: &'a [&'a [u8]],
    pub client_identifiers: &'a [&'a [u8]],
    pub response_country: &'a str,
    pub response_asn: u32,
    pub answer: bool,
}

impl<'a> DnsRequest<'a> {
    /// A request with a name, no client, and no DNS type or response data.
    pub fn new(hostname: &'a [u8]) -> Self {
        Self {
            hostname,
            ..Self::default()
        }
    }
}
