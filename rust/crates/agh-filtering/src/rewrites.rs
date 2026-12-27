//! Legacy DNS rewrites, `internal/filtering/rewrites.go`.

use std::collections::HashSet;

use agh_base::lower::to_lower;
use agh_base::netip::Addr;
use agh_base::netutil;
use agh_dnsmsg::{TYPE_A, TYPE_AAAA, TYPE_CNAME};

use crate::result::FilterResult;
use crate::{Reason, gosort};

/// A single legacy DNS rewrite record.  [`LegacyRewrite::normalize`] sets `ip`
/// and `rr_type`, which every record in a filter must have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyRewrite {
    /// An exact name or a wildcard such as `*.example.test`.
    pub domain: String,
    /// An address, a canonical name, `A`, or `AAAA`.
    pub answer: String,
    /// The address of an `A` or `AAAA` record, or the invalid address for the
    /// exceptions.
    pub ip: Addr,
    /// `A`, `AAAA`, or `CNAME`.
    pub rr_type: u16,
    /// Whether the record is active.
    pub enabled: bool,
}

impl LegacyRewrite {
    /// A record that still needs [`LegacyRewrite::normalize`].
    pub fn new(domain: impl Into<String>, answer: impl Into<String>, enabled: bool) -> Self {
        Self {
            domain: domain.into(),
            answer: answer.into(),
            enabled,
            ..Self::default()
        }
    }

    /// Normalizes the domain and derives the address and type of the answer.
    pub fn normalize(&mut self) -> Result<(), agh_base::Error> {
        self.domain = normalize_domain(&self.domain);

        match self.answer.as_str() {
            "AAAA" => {
                self.ip = Addr::default();
                self.rr_type = TYPE_AAAA;
            }
            "A" => {
                self.ip = Addr::default();
                self.rr_type = TYPE_A;
            }
            answer => match Addr::try_parse(answer) {
                Some(ip) => {
                    self.rr_type = if ip.is_4() { TYPE_A } else { TYPE_AAAA };
                    self.ip = ip;
                }
                None => {
                    netutil::validate_domain_name(answer).map_err(|err| {
                        let msg = format!("invalid CNAME target {}: {err}", quote(answer));
                        agh_base::Error::wrap(msg, err)
                    })?;
                    self.rr_type = TYPE_CNAME;
                }
            },
        }

        Ok(())
    }

    fn matches_qtype(&self, qtype: u16) -> bool {
        if self.rr_type == TYPE_CNAME {
            return true;
        }

        matches!(qtype, TYPE_A | TYPE_AAAA)
            && (self.rr_type == qtype || self.ip == Addr::default())
    }
}

fn quote(s: &str) -> String {
    agh_base::quote::quote(s)
}

/// `aghnet.NormalizeDomain`.
pub(crate) fn normalize_domain(host: &str) -> String {
    if host == "." {
        return host.to_owned();
    }

    to_lower(host.strip_suffix('.').unwrap_or(host)).into_owned()
}

fn is_wildcard(pattern: &str) -> bool {
    pattern.len() > 1 && pattern.starts_with("*.")
}

/// Returns the matching records, and whether the host matched any record at all.
fn find<'a>(
    entries: &'a [LegacyRewrite],
    host: &str,
    qtype: u16,
) -> (Vec<&'a LegacyRewrite>, bool) {
    let mut matched = false;
    let mut found = Vec::new();
    for e in entries.iter().filter(|e| e.enabled) {
        let wildcard_match = is_wildcard(&e.domain) && host.ends_with(&e.domain[1..]);
        if e.domain != host && !wildcard_match {
            continue;
        }

        matched = true;
        if e.matches_qtype(qtype) {
            found.push(e);
        }
    }

    // CNAME first, then exact before wildcard, then longer patterns first.
    gosort::sort_by(&mut found, |a, b| {
        let cname = |r: &LegacyRewrite| r.rr_type != TYPE_CNAME;
        cname(a).cmp(&cname(b)).then_with(|| {
            let (a_wild, b_wild) = (is_wildcard(&a.domain), is_wildcard(&b.domain));
            a_wild.cmp(&b_wild).then_with(|| {
                b.domain.len().cmp(&a.domain.len())
            })
        })
    });

    if let Some(i) = found.iter().position(|r| is_wildcard(&r.domain)) {
        found.truncate(i.max(1));
    }

    (found, matched)
}

/// `processRewrites`: the result of the legacy rewrites for `host`.  Only a
/// result with [`Reason::Rewritten`] applies.
pub(crate) fn process(entries: &[LegacyRewrite], host: &str, qtype: u16) -> FilterResult {
    let (mut rewrites, mut matched) = find(entries, host, qtype);
    if !matched {
        return FilterResult::default();
    }

    let mut res = FilterResult {
        reason: Reason::Rewritten,
        ..FilterResult::default()
    };
    let mut seen = HashSet::new();
    let orig_host = host;
    let mut host = host;

    while matched
        && let Some(rw) = rewrites.first().copied()
        && rw.rr_type == TYPE_CNAME
    {
        let answer = rw.answer.as_str();
        if orig_host == answer || rw.domain == answer {
            // A request for the name itself or a pattern rewritten to itself
            // is an exception.
            return FilterResult::default();
        } else if host == answer && is_wildcard(&rw.domain) {
            // A wildcard matching its own result, AdGuardHome issue 4016.
            res.canon_name = host.to_owned();
            break;
        }

        host = answer;
        if !seen.insert(host) {
            return res;
        }
        res.canon_name = host.to_owned();
        (rewrites, matched) = find(entries, host, qtype);
    }

    for rw in rewrites {
        if rw.rr_type == qtype && matches!(qtype, TYPE_A | TYPE_AAAA) {
            if rw.ip == Addr::default() {
                // An exception, which lets the upstream answer.
                res.reason = Reason::NotFilteredNotFound;
                return res;
            }
            res.ip_list.push(rw.ip.clone());
        }
    }

    res
}
