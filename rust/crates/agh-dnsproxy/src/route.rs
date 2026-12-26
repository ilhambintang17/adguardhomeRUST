//! Parsing and selection of reserved upstreams.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use agh_base::netutil::{SubnetSet, extract_reversed_addr, validate_domain_name};

use crate::{Error, Upstream};

type Servers = Vec<Arc<dyn Upstream>>;

/// Upstreams for the default route and designated domains.
#[derive(Default)]
pub struct Routes {
    pub default: Servers,
    reserved: HashMap<Vec<u8>, Servers>,
    wildcards: HashMap<Vec<u8>, Servers>,
    exact: HashMap<Vec<u8>, Servers>,
}

const UNQUALIFIED: &[u8] = b"unqualified_names";

impl Routes {
    /// Parses upstream lines using the caller's constructors for supported
    /// transport schemes. Successfully parsed entries survive a line error.
    pub fn parse(
        lines: &[impl AsRef<str>],
        mut upstream: impl FnMut(&str) -> Result<Arc<dyn Upstream>, Error>,
    ) -> (Self, Vec<Error>) {
        let mut routes = Self::default();
        let mut addresses = HashMap::new();
        let mut errors = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            let line = line.as_ref();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let result = routes.parse_line(line, &mut addresses, &mut upstream);
            if let Err(err) = result {
                errors.push(Error::new(format!("parsing error at index {index}: {err}")));
            }
        }
        (routes, errors)
    }

    fn parse_line(
        &mut self,
        line: &str,
        addresses: &mut HashMap<String, Arc<dyn Upstream>>,
        upstream: &mut impl FnMut(&str) -> Result<Arc<dyn Upstream>, Error>,
    ) -> Result<(), Error> {
        let mut domains = Vec::new();
        let mut endpoints = vec![line];
        if let Some(rest) = line.strip_prefix("[/") {
            let Some((list, servers)) = rest.split_once("/]") else {
                return Err(Error::new("wrong upstream format"));
            };
            endpoints = servers.split_whitespace().collect();
            if endpoints.is_empty() {
                return Err(Error::new("wrong upstream format"));
            }
            for (index, domain) in list.split('/').enumerate() {
                if domain.is_empty() {
                    domains.push((UNQUALIFIED.to_vec(), false));
                    continue;
                }
                let wildcard = domain.strip_prefix("*.");
                let name = wildcard.unwrap_or(domain);
                validate_domain_name(name)
                    .map_err(|err| Error::new(format!("domain at index {index}: {err}")))?;
                let mut name = agh_base::lower::to_lower_bytes(name.as_bytes()).into_owned();
                name.push(b'.');
                domains.push((name, wildcard.is_some()));
            }
        }
        if !domains.is_empty() && endpoints[0] == "#" {
            for (name, wildcard) in domains {
                if wildcard {
                    self.wildcards.insert(name, Vec::new());
                } else {
                    self.reserved.insert(name.clone(), Vec::new());
                    self.exact.insert(name, Vec::new());
                }
            }
            return Ok(());
        }
        for endpoint in endpoints {
            let server = if let Some(server) = addresses.get(endpoint) {
                server.clone()
            } else {
                let server = upstream(endpoint)
                    .map_err(|err| Error::new(format!("cannot prepare the upstream: {err}")))?;
                addresses.insert(endpoint.to_owned(), server.clone());
                server
            };
            if domains.is_empty() {
                self.default.push(server);
            } else {
                for (name, wildcard) in &domains {
                    let specific = if *wildcard {
                        &mut self.wildcards
                    } else {
                        &mut self.exact
                    };
                    specific
                        .entry(name.clone())
                        .or_default()
                        .push(server.clone());
                    self.reserved
                        .entry(name.clone())
                        .or_default()
                        .push(server.clone());
                }
            }
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.default.is_empty()
            && self.reserved.is_empty()
            && self.wildcards.is_empty()
            && self.exact.is_empty()
    }

    pub fn validate(&self) -> Result<(), Error> {
        if !self.default.is_empty() {
            return Ok(());
        }
        if self.reserved.is_empty() && self.wildcards.is_empty() && self.exact.is_empty() {
            return Err(Error::new("no upstream specified"));
        }
        Err(Error::new("default upstreams: no value"))
    }

    pub fn validate_private(&self, private_nets: &dyn SubnetSet) -> Result<(), Error> {
        self.validate()?;
        let domains: BTreeSet<&[u8]> = self
            .reserved
            .keys()
            .chain(self.wildcards.keys())
            .map(Vec::as_slice)
            .collect();
        let mut errors = Vec::new();
        for domain in domains {
            match extract_reversed_addr(domain) {
                Err(err) => errors.push(err.to_string()),
                Ok(prefix) if prefix.bits() == 0 => {}
                Ok(prefix) if !private_nets.contains(prefix.addr()) => {
                    errors.push(format!(
                        "reversed subnet in {} is not private",
                        agh_base::quote::quote(domain)
                    ));
                }
                Ok(_) => {}
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(Error::new(errors.join("\n")))
        }
    }

    pub fn select(&self, fqdn: &[u8], ds: bool) -> &[Arc<dyn Upstream>] {
        self.select_with_default(fqdn, ds, &self.default)
    }

    pub(crate) fn select_with_default<'a>(
        &'a self,
        fqdn: &[u8],
        ds: bool,
        default: &'a [Arc<dyn Upstream>],
    ) -> &'a [Arc<dyn Upstream>] {
        if self.reserved.is_empty() && self.wildcards.is_empty() {
            return default;
        }
        let lowered = agh_base::lower::to_lower_bytes(fqdn);
        let name = if ds {
            parent(&lowered).unwrap_or_default()
        } else {
            &lowered
        };
        if name.is_empty() {
            return default;
        }
        if self.wildcards.contains_key(name) {
            let exact = self.exact.get(name).filter(|servers| !servers.is_empty());
            let parent =
                parent(name).and_then(|p| self.wildcards.get(p).or_else(|| self.reserved.get(p)));
            return exact
                .or(parent)
                .filter(|servers| !servers.is_empty())
                .map_or(default, Vec::as_slice);
        }
        let mut domain = name;
        loop {
            if let Some(servers) = self
                .wildcards
                .get(domain)
                .or_else(|| self.reserved.get(domain))
            {
                return if servers.is_empty() { default } else { servers };
            }
            let Some(suffix) = parent(domain) else { break };
            if suffix.is_empty() {
                break;
            }
            domain = suffix;
        }
        if !name.is_empty()
            && name != b"."
            && !name.strip_suffix(b".").unwrap_or(name).contains(&b'.')
        {
            return self
                .reserved
                .get(UNQUALIFIED)
                .filter(|servers| !servers.is_empty())
                .map_or(default, Vec::as_slice);
        }
        default
    }
}

fn parent(name: &[u8]) -> Option<&[u8]> {
    let index = name.iter().position(|byte| *byte == b'.')?;
    Some(&name[index + 1..])
}
