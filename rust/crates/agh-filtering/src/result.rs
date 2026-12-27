//! Filtering results, `internal/filtering/{result,dnsrewrite}.go`.

use std::collections::BTreeMap;

use agh_base::netip::Addr;
use agh_urlfilter::{MatchedNetworkRule, RewriteValue};

use crate::Reason;

/// API identifiers of the built-in filter lists, `rulelist.APIID`.
pub mod list_id {
    pub const CUSTOM: i64 = 0;
    pub const ETC_HOSTS: i64 = -1;
    pub const BLOCKED_SERVICE: i64 = -2;
    pub const PARENTAL_CONTROL: i64 = -3;
    pub const SAFE_BROWSING: i64 = -4;
    pub const SAFE_SEARCH: i64 = -5;
}

/// A rule that contributed to a result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResultRule {
    /// The rule text.  It is empty for Safe Search.
    pub text: String,
    /// The address of a hosts-syntax or Safe Search rule, or the invalid
    /// address.
    pub ip: Addr,
    /// The filter-list identifier.
    pub filter_list_id: i64,
}

impl ResultRule {
    pub(crate) fn new(text: &[u8], list_id: u64) -> Self {
        Self {
            text: String::from_utf8_lossy(text).into_owned(),
            ip: Addr::default(),
            // The wrapping conversion is what keeps the API values of the
            // built-in lists negative, as in Go.
            filter_list_id: list_id as i64,
        }
    }

    pub(crate) fn from_network(rule: MatchedNetworkRule<'_>) -> Self {
        Self::new(rule.text(), rule.list_id())
    }
}

/// Records or a response code from `$dnsrewrite` rules or the hosts files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsRewriteResult {
    /// Values of the response by record type.  An empty list is Go's nil slice,
    /// which a hosts record of the wrong address family gives.
    pub response: BTreeMap<u16, Vec<RewriteValue>>,
    /// The response code.
    pub rcode: u16,
}

/// The result of checking one hostname, `filtering.Result`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterResult {
    /// The records of a `$dnsrewrite` or hosts-file rewrite.
    pub dns_rewrite_result: Option<DnsRewriteResult>,
    /// The CNAME of a rewrite, or empty.
    pub canon_name: String,
    /// The name of the blocked service, or empty.
    pub service_name: String,
    /// The addresses of a legacy rewrite.
    pub ip_list: Vec<Addr>,
    /// The applied rules.
    pub rules: Vec<ResultRule>,
    /// Why the request was filtered, allowed, or rewritten.
    pub reason: Reason,
    /// Whether the request must be blocked.
    pub is_filtered: bool,
}
