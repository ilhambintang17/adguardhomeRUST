//! DNS rewrites stored as filtering rules, the package
//! `internal/filtering/rewrite`.

use std::collections::HashSet;

use agh_base::lower::to_lower;
use agh_base::netip::Addr;
use agh_dnsmsg::{TYPE_A, TYPE_AAAA, TYPE_CNAME};
use agh_urlfilter::{DnsEngine, DnsRequest, DnsRewrite, MatchedNetworkRule, RuleList};
use parking_lot::RwLock;

/// A single rewrite record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Item {
    /// The domain pattern.
    pub domain: String,
    /// An address, a canonical name, or the exceptions `A` and `AAAA`.
    pub answer: String,
}

impl Item {
    pub fn new(domain: impl Into<String>, answer: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            answer: answer.into(),
        }
    }

    /// The filtering rule of the item.
    fn to_rule(&self) -> String {
        let domain = to_lower(&self.domain);
        match self.answer.as_str() {
            "A" | "AAAA" => format!("@@||{domain}^$dnstype={},dnsrewrite", self.answer),
            answer => {
                let typ = match Addr::try_parse(answer.as_bytes()) {
                    Some(addr) if addr.is_4() => "A",
                    Some(_) => "AAAA",
                    None => "CNAME",
                };

                format!("|{domain}^$dnsrewrite=NOERROR;{typ};{answer}")
            }
        }
    }
}

struct Inner {
    items: Vec<Item>,
    engine: DnsEngine,
}

/// `rewrite.DefaultStorage`.
pub struct DefaultStorage {
    list_id: u64,
    inner: RwLock<Inner>,
}

fn build(items: &[Item], list_id: u64) -> Result<DnsEngine, agh_base::Error> {
    let text = items
        .iter()
        .map(Item::to_rule)
        .collect::<Vec<_>>()
        .join("\n");

    DnsEngine::new([RuleList::new(list_id, text.into_bytes())])
        .map_err(|err| agh_base::Error::msg(format!("creating list storage: {err}")))
}

impl DefaultStorage {
    pub fn new(items: Vec<Item>, list_id: u64) -> Result<Self, agh_base::Error> {
        let engine = build(&items, list_id)?;

        Ok(Self {
            list_id,
            inner: RwLock::new(Inner { items, engine }),
        })
    }

    /// The rewrites that apply to the request.
    pub fn match_request(&self, request: &DnsRequest<'_>) -> Vec<DnsRewrite> {
        let inner = self.inner.read();
        let mut rules = inner.engine.match_request(request).dns_rewrites();

        let mut cnames = HashSet::new();
        let mut host = request.hostname.to_vec();
        while let Some(&first) = rules.first() {
            let Some(rewrite) = first.rewrite().filter(|r| !r.new_cname.is_empty()) else {
                break;
            };
            let answer = rewrite.new_cname.to_vec();

            // A rewrite of the host to itself is an exception.
            if request.hostname == answer {
                return Vec::new();
            }
            // A wildcard that matches its own result.
            if host == answer && is_wildcard(first) {
                return vec![rewrite.clone()];
            }
            if !cnames.insert(answer.clone()) {
                return Vec::new();
            }

            let next = DnsRequest {
                hostname: &answer,
                rr_type: request.rr_type,
                ..DnsRequest::default()
            };
            let next = inner.engine.match_request(&next).dns_rewrites();
            if !next.is_empty() {
                rules = next;
            }

            host = answer;
        }

        rules
            .iter()
            .filter_map(|r| r.rewrite())
            .filter(|r| matches_qtype(r, request.rr_type))
            .cloned()
            .collect()
    }

    pub fn add(&self, item: Item) -> Result<(), agh_base::Error> {
        let mut inner = self.inner.write();
        inner.items.push(item);
        inner.engine = build(&inner.items, self.list_id)?;

        Ok(())
    }

    /// Removes all items equal to `item`.
    pub fn remove(&self, item: &Item) -> Result<(), agh_base::Error> {
        let mut inner = self.inner.write();
        inner.items.retain(|i| i != item);
        inner.engine = build(&inner.items, self.list_id)?;

        Ok(())
    }

    pub fn list(&self) -> Vec<Item> {
        self.inner.read().items.clone()
    }
}

fn matches_qtype(rewrite: &DnsRewrite, qtype: u16) -> bool {
    // CNAMEs match all types.
    rewrite.rr_type == TYPE_CNAME
        || ((qtype == TYPE_A || qtype == TYPE_AAAA) && rewrite.rr_type == qtype)
}

fn is_wildcard(rule: MatchedNetworkRule<'_>) -> bool {
    rule.text().starts_with(b"|*.")
}

#[cfg(test)]
mod tests {
    use super::Item;

    #[test]
    fn item_to_rule_matches_go() {
        for (domain, answer, want) in [
            (
                "example.org",
                "1.1.1.1",
                "|example.org^$dnsrewrite=NOERROR;A;1.1.1.1",
            ),
            (
                "example.org",
                "1:2:3::4",
                "|example.org^$dnsrewrite=NOERROR;AAAA;1:2:3::4",
            ),
            (
                "example.org",
                "other.org",
                "|example.org^$dnsrewrite=NOERROR;CNAME;other.org",
            ),
            (
                "*.example.org",
                "other.org",
                "|*.example.org^$dnsrewrite=NOERROR;CNAME;other.org",
            ),
            ("EXAMPLE.ORG", "A", "@@||example.org^$dnstype=A,dnsrewrite"),
            (
                "example.org",
                "AAAA",
                "@@||example.org^$dnstype=AAAA,dnsrewrite",
            ),
        ] {
            assert_eq!(
                Item::new(domain, answer).to_rule(),
                want,
                "{domain} -> {answer}"
            );
        }
    }
}
