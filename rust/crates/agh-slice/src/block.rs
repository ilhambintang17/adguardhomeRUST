//! Blocking by filter rules, with the reply that `goslice` builds.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use agh_dnsmsg::{CLASS_INET, Msg, RData, Record, TYPE_A, TYPE_AAAA};
use agh_dnsproxy::{Handler, Handling, Proxy, Request};
use agh_urlfilter::{DnsEngine, DnsRequest};

pub(crate) struct Blocker {
    pub(crate) engine: DnsEngine,
    pub(crate) enabled: bool,
    pub(crate) ttl: u32,
}

impl Blocker {
    /// The reply for a blocked question, if a rule blocks it. Like `goslice`,
    /// only network rules block: hosts-file rules leave the query alone.
    fn block(&self, request: &Msg) -> Option<Msg> {
        let question = request.question.first().filter(|_| self.enabled)?;
        let name = question.name.to_ascii_lowercase();
        let mut query = DnsRequest::new(name.strip_suffix(b".").unwrap_or(&name));
        query.rr_type = question.qtype;
        self.engine
            .match_request(&query)
            .network_rule
            .filter(|rule| !rule.is_allow())?;

        let mut reply = Msg::default();
        reply.set_reply(request);
        reply.recursion_available = true;
        let data = match question.qtype {
            TYPE_A => Some(RData::A(Some(Ipv4Addr::UNSPECIFIED))),
            TYPE_AAAA => Some(RData::Aaaa(Some(Ipv6Addr::UNSPECIFIED))),
            _ => None,
        };
        if let Some(data) = data {
            let mut record = Record::new(question.name.clone(), question.qtype, self.ttl, data);
            record.class = CLASS_INET;
            reply.answer.push(record);
        }
        Some(reply)
    }
}

impl Handler for Blocker {
    fn handle<'a>(&'a self, proxy: &'a Arc<Proxy>, request: Request) -> Handling<'a> {
        Box::pin(async move {
            if let Some(reply) = self.block(&request.message) {
                return Some(reply);
            }
            Some(proxy.resolve(request).await.message)
        })
    }
}

#[cfg(test)]
mod tests {
    use agh_dnsmsg::{Msg, TYPE_A, TYPE_AAAA, TYPE_MX};
    use agh_urlfilter::{DnsEngine, RuleList};

    use super::Blocker;

    fn blocker(rules: &str, enabled: bool) -> Blocker {
        Blocker {
            engine: DnsEngine::new([RuleList::new(1, rules.as_bytes())]).unwrap_or_else(|err| {
                panic!("building engine: {err}");
            }),
            enabled,
            ttl: 10,
        }
    }

    fn query(name: &str, qtype: u16) -> Msg {
        let mut msg = Msg::default();
        msg.set_question(name.as_bytes().to_vec(), qtype);
        msg
    }

    #[test]
    fn network_rules_block() {
        let blocker = blocker(
            "||ads.example^\n@@||ok.ads.example^\n0.0.0.0 hosts.example\n",
            true,
        );
        for (name, qtype, answers) in [
            ("ADS.example.", TYPE_A, Some(1)),
            ("x.ads.example.", TYPE_AAAA, Some(1)),
            ("ads.example.", TYPE_MX, Some(0)),
            ("ok.ads.example.", TYPE_A, None),
            ("hosts.example.", TYPE_A, None),
            ("other.example.", TYPE_A, None),
            (".", TYPE_A, None),
        ] {
            let reply = blocker.block(&query(name, qtype));
            assert_eq!(reply.map(|r| r.answer.len()), answers, "{name} {qtype}");
        }
    }

    #[test]
    fn disabled_filtering_blocks_nothing() {
        let blocker = blocker("||ads.example^\n", false);
        assert!(blocker.block(&query("ads.example.", TYPE_A)).is_none());
    }
}
