//! Blocking by filter rules, with the replies of AdGuard Home.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use agh_dnsmsg::{CLASS_INET, Msg, RData, Record, Soa, TYPE_A, TYPE_AAAA, TYPE_HTTPS, TYPE_SOA};
use agh_dnsproxy::{Handler, Handling, Proxy, Request};
use agh_urlfilter::{DnsEngine, DnsRequest};

pub(crate) struct Blocker {
    /// The `filters` lists.
    pub(crate) block: DnsEngine,
    /// The `whitelist_filters` lists, which outrank every block list.
    pub(crate) allow: DnsEngine,
    pub(crate) enabled: bool,
    pub(crate) ttl: u32,
}

/// The negative-caching TTL that AdGuard Home uses when the blocked response
/// TTL is zero.
const DEFAULT_SOA_TTL: u32 = 3600;

impl Blocker {
    /// The reply for a filtered question in the default blocking mode, as
    /// `CheckHost` and `genDNSFilterMessage` of AdGuard Home decide it.
    fn filtered(&self, request: &Msg) -> Option<Msg> {
        let question = request.question.first().filter(|_| self.enabled)?;
        let name = question.name.to_ascii_lowercase();
        let mut query = DnsRequest::new(name.strip_suffix(b".").unwrap_or(&name));
        query.rr_type = question.qtype;
        if self.allow.match_request(&query).matched() {
            return None;
        }

        let found = self.block.match_request(&query);
        // Only hosts-file rules of the asked family give addresses.
        let rules = match found.network_rule {
            Some(rule) if rule.is_allow() => return None,
            Some(_) => &[][..],
            None if !found.matched() => return None,
            None if question.qtype == TYPE_A => &found.host_rules_v4,
            None if question.qtype == TYPE_AAAA => &found.host_rules_v6,
            None => &[],
        };

        let mut reply = Msg {
            recursion_available: true,
            compress: true,
            ..Msg::default()
        };
        reply.set_reply(request);
        if let Some(opt) = request.edns0() {
            reply.set_edns0(opt.udp_size(), opt.do_bit());
        }
        let record = |rtype, ttl, data| {
            let mut record = Record::new(question.name.clone(), rtype, ttl, data);
            record.class = CLASS_INET;
            record
        };
        match question.qtype {
            TYPE_A | TYPE_AAAA => {
                let mut addresses: Vec<IpAddr> = Vec::new();
                for rule in rules {
                    // An IPv4-mapped address of an IPv6 rule stays IPv6.
                    let address = match rule.ip.as_4() {
                        Some(ip) if rule.ip.is_4() => IpAddr::from(ip),
                        _ => IpAddr::from(rule.ip.as_16()),
                    };
                    if !addresses.contains(&address) {
                        addresses.push(address);
                    }
                }
                if addresses.is_empty() {
                    addresses.push(if question.qtype == TYPE_A {
                        Ipv4Addr::UNSPECIFIED.into()
                    } else {
                        Ipv6Addr::UNSPECIFIED.into()
                    });
                }
                reply.answer = addresses
                    .into_iter()
                    .map(|address| {
                        let data = match address {
                            IpAddr::V4(ip) => RData::A(Some(ip)),
                            IpAddr::V6(ip) => RData::Aaaa(Some(ip)),
                        };
                        record(question.qtype, self.ttl, data)
                    })
                    .collect();
            }
            // An empty answer, without an authority section.
            TYPE_HTTPS => {}
            _ => {
                let mut mbox = b"hostmaster.".to_vec();
                if question.name != b"." {
                    mbox.extend_from_slice(&question.name);
                }
                let soa = Soa {
                    ns: b"fake-for-negative-caching.adguard.com.".to_vec(),
                    mbox,
                    serial: 100_500,
                    refresh: 1800,
                    retry: 900,
                    expire: 604_800,
                    minttl: 86_400,
                };
                let ttl = if self.ttl == 0 {
                    DEFAULT_SOA_TTL
                } else {
                    self.ttl
                };
                reply
                    .ns
                    .push(record(TYPE_SOA, ttl, RData::Soa(Box::new(soa))));
            }
        }
        Some(reply)
    }
}

impl Handler for Blocker {
    fn handle<'a>(&'a self, proxy: &'a Arc<Proxy>, request: Request) -> Handling<'a> {
        Box::pin(async move {
            if let Some(reply) = self.filtered(&request.message) {
                return Some(reply);
            }
            Some(proxy.resolve(request).await.message)
        })
    }
}

#[cfg(test)]
mod tests {
    use agh_dnsmsg::{Msg, RData, TYPE_A, TYPE_AAAA, TYPE_HTTPS, TYPE_MX};
    use agh_urlfilter::{DnsEngine, RuleList};

    use super::Blocker;

    fn engine(rules: &str) -> DnsEngine {
        DnsEngine::new([RuleList::new(1, rules.as_bytes())]).unwrap_or_else(|err| {
            panic!("building engine: {err}");
        })
    }

    fn blocker(rules: &str, enabled: bool) -> Blocker {
        Blocker {
            block: engine(rules),
            allow: engine("||allowlisted.example^\n"),
            enabled,
            ttl: 10,
        }
    }

    fn query(name: &str, qtype: u16) -> Msg {
        let mut msg = Msg::default();
        msg.set_question(name.as_bytes().to_vec(), qtype);
        msg
    }

    /// The answers as addresses, then the size of the authority section.
    fn shape(reply: &Msg) -> (Vec<String>, usize) {
        let answers = reply.answer.iter().map(|record| match record.data {
            RData::A(Some(ip)) => ip.to_string(),
            RData::Aaaa(Some(ip)) => ip.to_string(),
            _ => "other".to_owned(),
        });
        (answers.collect(), reply.ns.len())
    }

    #[test]
    fn replies_by_rule_and_type() {
        let blocker = blocker(
            "||ads.example^\n@@||ok.ads.example^\n10.0.0.1 hosts.example\n\
             10.0.0.2 hosts.example\n10.0.0.1 hosts.example\n::1 v6.example\n\
             ||allowlisted.example^\n",
            true,
        );
        let ip = |list: &[&str]| Some((list.iter().map(|a| (*a).to_owned()).collect(), 0));
        let soa = Some((Vec::new(), 1));
        let empty = Some((Vec::new(), 0));
        for (name, qtype, want) in [
            ("ADS.example.", TYPE_A, ip(&["0.0.0.0"])),
            ("x.ads.example.", TYPE_AAAA, ip(&["::"])),
            ("ads.example.", TYPE_MX, soa.clone()),
            ("ads.example.", TYPE_HTTPS, empty.clone()),
            ("ok.ads.example.", TYPE_A, None),
            ("hosts.example.", TYPE_A, ip(&["10.0.0.1", "10.0.0.2"])),
            ("hosts.example.", TYPE_AAAA, ip(&["::"])),
            ("hosts.example.", TYPE_MX, soa),
            ("hosts.example.", TYPE_HTTPS, empty),
            ("v6.example.", TYPE_A, ip(&["0.0.0.0"])),
            ("v6.example.", TYPE_AAAA, ip(&["::1"])),
            ("allowlisted.example.", TYPE_A, None),
            ("other.example.", TYPE_A, None),
            (".", TYPE_A, None),
        ] {
            let reply = blocker.filtered(&query(name, qtype));
            assert_eq!(reply.as_ref().map(shape), want, "{name} {qtype}");
        }
    }

    #[test]
    fn disabled_filtering_blocks_nothing() {
        let blocker = blocker("||ads.example^\n0.0.0.0 hosts.example\n", false);
        for name in ["ads.example.", "hosts.example."] {
            assert!(blocker.filtered(&query(name, TYPE_A)).is_none(), "{name}");
        }
    }
}
