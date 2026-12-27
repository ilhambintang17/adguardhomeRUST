//! `checkChainConstraints` of `crypto/x509` (`constraints.go`).

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use agh_base::quote::quote;

use crate::tls::x509::{self, Certificate, IpNet, Mailbox, UriName};

/// Constraints sorted and without those covered by an earlier one.
fn sort_and_prune<T: Clone>(
    mut set: Vec<T>,
    compare: impl Fn(&T, &T) -> Ordering,
    subset: impl Fn(&T, &T) -> bool,
) -> Vec<T> {
    set.sort_by(compare);
    set.dedup_by(|next, kept| subset(kept, next));
    set
}

/// The constraint that is `value` or may cover it: the last one before it.
fn search<T>(
    set: &[T],
    compare: impl Fn(&T) -> Ordering,
    matches: impl Fn(&T) -> bool,
) -> Option<&T> {
    let i = set.partition_point(|c| compare(c) == Ordering::Less);
    if let Some(found) = set.get(i)
        && compare(found) == Ordering::Equal
    {
        return Some(found);
    }
    set.get(i.saturating_sub(1)).filter(|c| matches(c))
}

/// `dnsHasSuffix`: whether `a` is `b` or covers it.
fn dns_has_suffix(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let Some(offset) = b.len().checked_sub(a.len()) else {
        return false;
    };
    a.eq_ignore_ascii_case(&b[offset..])
        && (a.first() == Some(&b'.') || offset == 0 || b[offset - 1] == b'.')
}

/// `dnsCompare`: from the end, without case, the period before all others.
fn dns_compare(a: &str, b: &str) -> Ordering {
    let key = |c: &u8| {
        if *c == b'.' {
            0
        } else {
            c.to_ascii_lowercase()
        }
    };
    a.as_bytes()
        .iter()
        .rev()
        .map(key)
        .cmp(b.as_bytes().iter().rev().map(key))
}

/// From the first dot on, or nothing for a single label.
fn trim_first_label(name: &str) -> &str {
    name.find('.').map_or("", |i| &name[i..])
}

struct Dns {
    /// An empty constraint covers every name.
    all: bool,
    set: Vec<String>,
    /// For excluded names: constraints without their first label, for wildcards.
    parents: HashMap<String, String>,
}

impl Dns {
    fn new(list: &[String], permitted: bool) -> Option<Self> {
        if list.is_empty() {
            return None;
        }
        let all = list.iter().any(String::is_empty);
        let set = if all {
            Vec::new()
        } else {
            sort_and_prune(
                list.to_vec(),
                |a, b| dns_compare(a, b),
                |a, b| dns_has_suffix(a, b),
            )
        };
        let mut parents = HashMap::new();
        if !permitted {
            for name in &set {
                let name = name.to_ascii_lowercase();
                let parent = trim_first_label(&name).to_owned();
                if !parent.is_empty() {
                    parents.insert(parent, name);
                }
            }
        }
        Some(Self { all, set, parents })
    }

    /// The constraint that covers `name`.
    fn query(&self, name: &str) -> Option<&str> {
        if self.all {
            return Some("");
        }
        if let Some(c) = search(
            &self.set,
            |c| dns_compare(c, name),
            |c| dns_has_suffix(c, name),
        ) {
            return Some(c);
        }
        if name.starts_with('*') {
            let name = name.to_ascii_lowercase();
            return self
                .parents
                .get(trim_first_label(&name))
                .map(String::as_str);
        }
        None
    }
}

fn octets(ip: &IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}

/// `net.IPNet.Contains`; an IPv4-mapped address counts as IPv4.
fn contains(net: &IpNet, ip: &[u8]) -> bool {
    let ip = match ip {
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, v4 @ ..] if v4.len() == 4 => v4,
        _ => ip,
    };
    net.ip.len() == ip.len()
        && net
            .ip
            .iter()
            .zip(&net.mask)
            .zip(ip)
            .all(|((n, m), b)| n & m == b & m)
}

struct Ips {
    v4: Vec<IpNet>,
    v6: Vec<IpNet>,
}

impl Ips {
    fn new(list: &[IpNet]) -> Option<Self> {
        if list.is_empty() {
            return None;
        }
        let masked = list.iter().map(|n| IpNet {
            ip: n.ip.iter().zip(&n.mask).map(|(a, m)| a & m).collect(),
            mask: n.mask.clone(),
        });
        let (v4, v6): (Vec<_>, Vec<_>) = masked.partition(|n| n.ip.len() == 4);
        let prune = |set| {
            sort_and_prune(
                set,
                |a: &IpNet, b: &IpNet| a.ip.cmp(&b.ip).then_with(|| a.mask.cmp(&b.mask)),
                |a, b| {
                    let last: Vec<u8> = b.ip.iter().zip(&b.mask).map(|(a, m)| a | !m).collect();
                    contains(a, &b.ip) && contains(a, &last)
                },
            )
        };
        Some(Self {
            v4: prune(v4),
            v6: prune(v6),
        })
    }

    fn query(&self, ip: &[u8]) -> Option<&IpNet> {
        let set = if ip.len() == 4 { &self.v4 } else { &self.v6 };
        search(set, |c| c.ip.as_slice().cmp(ip), |c| contains(c, ip))
    }
}

struct Emails {
    /// Whole mailboxes, with the domain in lower case.
    full: HashSet<(String, String)>,
    domains: Option<Dns>,
}

impl Emails {
    fn new(list: &[String], permitted: bool) -> Option<Self> {
        if list.is_empty() {
            return None;
        }
        let (full, domains): (Vec<_>, Vec<_>) = list.iter().cloned().partition(|c| c.contains('@'));
        Some(Self {
            full: full
                .iter()
                .filter_map(|c| x509::parse_mailbox(c))
                .map(|m| (m.local, m.domain.to_ascii_lowercase()))
                .collect(),
            domains: Dns::new(&domains, permitted),
        })
    }

    fn query(&self, email: &Mailbox) -> Option<String> {
        let key = (email.local.clone(), email.domain.clone());
        if self.full.contains(&key) {
            return Some(format!("{}@{}", email.local, email.domain));
        }
        self.domains
            .as_ref()?
            .query(&email.domain)
            .map(str::to_owned)
    }
}

/// The permitted and excluded names of one certificate.
struct Level {
    index: usize,
    ips: [Option<Ips>; 2],
    dns: [Option<Dns>; 2],
    uris: [Option<Dns>; 2],
    emails: [Option<Emails>; 2],
}

/// `checkConstraints`.
fn check_name<C>(
    kind: &str,
    name: &str,
    permitted: &Option<C>,
    excluded: &Option<C>,
    query: impl Fn(&C) -> Option<String>,
) -> Result<(), String> {
    if permitted.as_ref().is_some_and(|c| query(c).is_none()) {
        return Err(format!(
            "{kind} {} is not permitted by any constraint",
            quote(name)
        ));
    }
    if let Some(constraint) = excluded.as_ref().and_then(query) {
        return Err(format!(
            "{kind} {} is excluded by constraint {}",
            quote(name),
            quote(constraint)
        ));
    }
    Ok(())
}

impl Level {
    fn new(index: usize, c: &Certificate) -> Self {
        let (p, e) = (&c.permitted, &c.excluded);
        Self {
            index,
            ips: [Ips::new(&p.ips), Ips::new(&e.ips)],
            dns: [Dns::new(&p.dns, true), Dns::new(&e.dns, false)],
            uris: [Dns::new(&p.uris, true), Dns::new(&e.uris, false)],
            emails: [Emails::new(&p.emails, true), Emails::new(&e.emails, false)],
        }
    }

    fn check(
        &self,
        c: &Certificate,
        uris: &[(&UriName, String)],
        emails: &[Mailbox],
    ) -> Result<(), String> {
        for ip in &c.ip_addresses {
            let bytes = octets(ip);
            let [permitted, excluded] = &self.ips;
            check_name(
                "IP address",
                &ip.to_canonical().to_string(),
                permitted,
                excluded,
                |set| {
                    set.query(&bytes).map(|n| {
                        let bits: u32 = n.mask.iter().map(|b| b.count_ones()).sum();
                        let ip = <[u8; 4]>::try_from(n.ip.as_slice())
                            .map(IpAddr::from)
                            .ok()
                            .or_else(|| {
                                <[u8; 16]>::try_from(n.ip.as_slice()).map(IpAddr::from).ok()
                            })
                            .map(|ip| ip.to_string())
                            .unwrap_or_default();
                        format!("{ip}/{bits}")
                    })
                },
            )?;
        }
        let dns = |set: &Dns, name: &str| set.query(name).map(str::to_owned);
        for name in &c.dns_names {
            if !x509::domain_name_valid(name.as_bytes(), false) {
                return Err(format!("x509: cannot parse dnsName {}", quote(name)));
            }
            let [permitted, excluded] = &self.dns;
            check_name("DNS name", name, permitted, excluded, |s| dns(s, name))?;
        }
        for (uri, host) in uris {
            if !x509::domain_name_valid(host.as_bytes(), false) {
                return Err(format!(
                    "x509: internal error: URI SAN {} failed to parse",
                    quote(&uri.uri)
                ));
            }
            let [permitted, excluded] = &self.uris;
            check_name("URI", &uri.uri, permitted, excluded, |s| dns(s, host))?;
        }
        for email in emails {
            let name = format!("{}@{}", email.local, email.domain);
            if !x509::domain_name_valid(email.domain.as_bytes(), false) {
                return Err(format!("x509: cannot parse rfc822Name {}", quote(&name)));
            }
            let [permitted, excluded] = &self.emails;
            check_name("email address", &name, permitted, excluded, |s| {
                s.query(email)
            })?;
        }
        Ok(())
    }
}

/// The host of a URI to compare with the constraints, as `parseURIs`.
fn uri_host(uri: &UriName) -> Result<String, String> {
    let mut host = uri.host.to_ascii_lowercase();
    if host.is_empty() {
        return Err(format!(
            "URI with empty host ({}) cannot be matched against constraints",
            quote(&uri.uri)
        ));
    }
    if host.contains(':') && !host.ends_with(']') {
        host = agh_base::netutil::split_host_port_text(&uri.host)
            .map_err(|e| format!("cannot parse URI host {}: {e}", quote(&uri.host)))?
            .0
            .to_owned();
    }
    if agh_base::netip::Addr::parse(&host).is_ok() || (host.starts_with('[') && host.ends_with(']'))
    {
        return Err(format!(
            "URI with IP ({}) cannot be matched against constraints",
            quote(&uri.uri)
        ));
    }
    Ok(host)
}

fn check(chain: &[&Certificate]) -> Result<(), String> {
    let levels: Vec<Level> = chain
        .iter()
        .enumerate()
        .filter(|(_, c)| c.name_constraints_present)
        .map(|(i, c)| Level::new(i, c))
        .collect();
    if levels.is_empty() {
        return Ok(());
    }
    let mut first = 0;
    for (i, c) in chain.iter().enumerate() {
        if c.san.is_none() {
            continue;
        }
        // Only the constraints of certificates above this one apply.
        while levels.get(first).is_some_and(|l| l.index <= i) {
            first += 1;
        }
        // Go stops here even if a later certificate has names.
        if first == levels.len() {
            return Ok(());
        }
        let uris = c
            .uri_names
            .iter()
            .map(|u| uri_host(u).map(|h| (u, h)))
            .collect::<Result<Vec<_>, _>>()?;
        let emails = c
            .email_addresses
            .iter()
            .map(|e| {
                x509::parse_mailbox(e)
                    .map(|m| Mailbox {
                        domain: m.domain.to_ascii_lowercase(),
                        ..m
                    })
                    .ok_or_else(|| format!("cannot parse rfc822Name {}", quote(e)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        for level in &levels[first..] {
            level.check(c, &uris, &emails)?;
        }
    }
    Ok(())
}

/// Checks the names of each certificate against those above it.
pub(crate) fn check_chain_constraints(chain: &[&Certificate]) -> Result<(), String> {
    check(chain).map_err(|text| {
        format!(
            "x509: a root or intermediate certificate is not authorized to sign for this name: {text}"
        )
    })
}
