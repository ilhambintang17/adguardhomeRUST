//! Matching against the operating system hosts files,
//! `internal/filtering/hosts.go`.

use agh_base::hostsfile::{DefaultStorage, Storage};
use agh_base::netip::Addr;
use agh_base::netutil;
use agh_dnsmsg::{TYPE_A, TYPE_AAAA, TYPE_PTR};
use agh_urlfilter::RewriteValue;

use crate::Reason;
use crate::result::{DnsRewriteResult, FilterResult, ResultRule, list_id};

/// The hosts records of the system, `hostsfile.Storage`.  The hosts container
/// that watches the files implements it, so it returns owned values.
pub trait HostsSource: Send + Sync {
    /// The names of `addr` in original case and adding order.
    fn by_addr(&self, addr: &Addr) -> Vec<String>;

    /// The addresses of `name`, matched case-insensitively.
    fn by_name(&self, name: &str) -> Vec<Addr>;
}

impl HostsSource for DefaultStorage {
    fn by_addr(&self, addr: &Addr) -> Vec<String> {
        Storage::by_addr(self, addr.clone()).to_vec()
    }

    fn by_name(&self, name: &str) -> Vec<Addr> {
        Storage::by_name(self, name).to_vec()
    }
}

/// `matchSysHosts` without the settings checks.
pub(crate) fn match_hosts(hosts: &dyn HostsSource, host: &str, qtype: u16) -> FilterResult {
    let mut values = Vec::new();
    let mut rules = Vec::new();
    let rule = |addr: &Addr, name: &str| ResultRule {
        text: format!("{addr} {name}"),
        ip: Addr::default(),
        filter_list_id: list_id::ETC_HOSTS,
    };

    match qtype {
        TYPE_A | TYPE_AAAA => {
            for addr in hosts.by_name(host) {
                rules.push(rule(&addr, host));
                let fits = if qtype == TYPE_A {
                    addr.is_4()
                } else {
                    addr.is_6()
                };
                if fits {
                    values.push(RewriteValue::Address(addr));
                }
            }
        }
        TYPE_PTR => {
            let Ok(addr) = netutil::ip_from_reversed_addr(host) else {
                return FilterResult::default();
            };
            for name in hosts.by_addr(&addr) {
                rules.push(rule(&addr, &name));
                values.push(RewriteValue::Text(name.into_bytes().into()));
            }
        }
        _ => return FilterResult::default(),
    }

    if rules.is_empty() {
        return FilterResult::default();
    }

    FilterResult {
        dns_rewrite_result: Some(DnsRewriteResult {
            response: [(qtype, values)].into(),
            rcode: 0,
        }),
        rules,
        reason: Reason::RewrittenAutoHosts,
        ..FilterResult::default()
    }
}
