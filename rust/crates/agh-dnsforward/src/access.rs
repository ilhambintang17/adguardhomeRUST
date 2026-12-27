//! Access settings: `internal/dnsforward/access.go`.

use std::collections::{BTreeSet, HashSet};

use agh_base::netip::{Addr, Prefix};
use agh_base::netutil::validate_hostname_label;
use agh_base::quote::quote;
use agh_urlfilter::{DnsEngine, DnsRequest, RuleList};

/// Checks a ClientID, with the text of `client.ValidateClientID`.
pub fn validate_client_id(id: &str) -> Result<(), String> {
    validate_hostname_label(id).map_err(|err| {
        // Go drops golibs' wrapper around the reason and adds its own.
        let text = err.to_string();
        let prefix = format!("bad hostname label {}: ", quote(id));
        let reason = text.strip_prefix(prefix.as_str()).unwrap_or(text.as_str());

        format!("invalid clientid {}: {reason}", quote(id))
    })
}

#[derive(Default)]
struct ClientSet {
    ips: HashSet<Addr>,
    nets: Vec<Prefix>,
    ids: HashSet<String>,
}

impl ClientSet {
    fn parse(clients: &[String]) -> Result<Self, String> {
        let mut set = Self::default();
        for (i, s) in clients.iter().enumerate() {
            if let Some(ip) = Addr::try_parse(s) {
                set.ips.insert(ip);
            } else if let Ok(net) = Prefix::parse(s) {
                set.nets.push(net);
            } else if validate_client_id(s).is_ok() {
                set.ids.insert(s.to_lowercase());
            } else {
                return Err(format!(
                    "value {} at index {i}: bad ip, cidr, or clientid",
                    quote(s)
                ));
            }
        }

        Ok(set)
    }

    fn is_empty(&self) -> bool {
        self.ips.is_empty() && self.nets.is_empty() && self.ids.is_empty()
    }
}

/// `accessManager`.
pub struct Access {
    allowed: ClientSet,
    blocked: ClientSet,
    blocked_hosts: DnsEngine,
}

impl Access {
    pub fn new(
        allowed: &[String],
        blocked: &[String],
        blocked_hosts: &[String],
    ) -> Result<Self, String> {
        let allowed = ClientSet::parse(allowed).map_err(|e| format!("adding allowed: {e}"))?;
        let blocked = ClientSet::parse(blocked).map_err(|e| format!("adding blocked: {e}"))?;
        let mut rules = String::new();
        for h in blocked_hosts {
            rules.push_str(&h.to_lowercase());
            rules.push('\n');
        }
        let blocked_hosts = DnsEngine::new([RuleList::new(0, rules.into_bytes())])
            .map_err(|e| format!("adding blocked hosts: {e}"))?;

        Ok(Self {
            allowed,
            blocked,
            blocked_hosts,
        })
    }

    fn allowlist_mode(&self) -> bool {
        !self.allowed.is_empty()
    }

    /// Reports whether the ClientID is blocked.  The check ignores case.
    pub fn is_blocked_client_id(&self, id: &str) -> bool {
        let allowlist = self.allowlist_mode();
        if id.is_empty() {
            return allowlist;
        }
        let id = id.to_lowercase();
        if allowlist {
            !self.allowed.ids.contains(&id)
        } else {
            self.blocked.ids.contains(&id)
        }
    }

    /// Reports whether the name is blocked.
    pub fn is_blocked_host(&self, host: &[u8], qtype: u16) -> bool {
        let mut request = DnsRequest::new(host);
        request.rr_type = qtype;

        self.blocked_hosts.match_request(&request).matched()
    }

    /// Returns the blocking status of an address and the rule behind it.
    pub fn is_blocked_ip(&self, ip: &Addr) -> (bool, String) {
        let allowlist = self.allowlist_mode();
        let set = if allowlist {
            &self.allowed
        } else {
            &self.blocked
        };
        if set.ips.contains(ip) {
            return (!allowlist, ip.to_string());
        }
        for net in &set.nets {
            // Prefixes have no zones.
            if net.contains(ip.without_zone()) {
                return (!allowlist, net.to_string());
            }
        }

        (allowlist, String::new())
    }

    /// `Server.IsBlockedClient`.
    pub fn is_blocked_client(&self, ip: Option<&Addr>, client_id: &str) -> (bool, String) {
        let (by_ip, rule) = ip.map_or((false, String::new()), |ip| self.is_blocked_ip(ip));
        let by_id = self.is_blocked_client_id(client_id);
        // In allowlist mode one passing check is enough.
        let blocked = if self.allowlist_mode() {
            if by_ip && by_id {
                return (true, rule);
            }
            false
        } else {
            by_ip || by_id
        };
        let rule = if rule.is_empty() {
            client_id.to_owned()
        } else {
            rule
        };

        (blocked, rule)
    }
}

/// `validateStrUniq`: the lowercased values, or the duplicates.
fn unique(strs: &[String]) -> Result<BTreeSet<String>, String> {
    let mut set = BTreeSet::new();
    let mut dup = Vec::new();
    for s in strs {
        let lowered = match s.split_once('%') {
            Some((cli, zone)) => format!("{}%{zone}", cli.to_lowercase()),
            None => s.to_lowercase(),
        };
        if !set.insert(lowered) {
            dup.push(s.as_str());
        }
    }
    if dup.is_empty() {
        return Ok(set);
    }
    dup.sort_unstable();

    Err(format!("duplicated values: [{}]", dup.join(" ")))
}

/// `validateAccessSet`, for the settings API.
pub fn validate_access_lists(
    allowed: &[String],
    disallowed: &[String],
    blocked_hosts: &[String],
) -> Result<(), String> {
    let allowed = unique(allowed).map_err(|e| format!("validating allowed clients: {e}"))?;
    let disallowed =
        unique(disallowed).map_err(|e| format!("validating disallowed clients: {e}"))?;
    unique(blocked_hosts).map_err(|e| format!("validating blocked hosts: {e}"))?;
    let both: Vec<_> = allowed.intersection(&disallowed).cloned().collect();
    if both.is_empty() {
        return Ok(());
    }

    Err(format!(
        "items in allowed and disallowed clients intersect: [{}]",
        both.join(" ")
    ))
}
