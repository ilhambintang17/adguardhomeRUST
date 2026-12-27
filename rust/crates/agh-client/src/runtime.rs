//! Runtime client information gathered from local and network sources.

use std::collections::BTreeMap;
use std::fmt;

use agh_base::netip::Addr;

use crate::whois::WhoisInfo;

/// The source of a runtime client's selected hostname.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Source {
    /// No source currently has client information.
    #[default]
    None = 0,
    /// WHOIS registry data.
    Whois = 1,
    /// ARP neighbor data.
    Arp = 2,
    /// Reverse DNS data.
    Rdns = 3,
    /// DHCP lease data.
    Dhcp = 4,
    /// The system hosts file.
    HostsFile = 5,
    /// Persistent client configuration.
    Persistent = 6,
}

impl Source {
    /// The Go-compatible human-readable source name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None | Self::Persistent => "",
            Self::Whois => "WHOIS",
            Self::Arp => "ARP",
            Self::Rdns => "rDNS",
            Self::Dhcp => "DHCP",
            Self::HostsFile => "etc/hosts",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Runtime information for one client address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeClient {
    ip: Addr,
    whois: Option<WhoisInfo>,
    arp: Option<Vec<String>>,
    rdns: Option<Vec<String>>,
    dhcp: Option<Vec<String>>,
    hosts_file: Option<Vec<String>>,
}

impl RuntimeClient {
    /// Creates an empty runtime client for `ip`.
    pub fn new(ip: Addr) -> Self {
        Self {
            ip,
            whois: None,
            arp: None,
            rdns: None,
            dhcp: None,
            hosts_file: None,
        }
    }

    /// The address associated with this runtime client.
    pub fn addr(&self) -> &Addr {
        &self.ip
    }

    pub(crate) fn has_hosts_file(&self) -> bool {
        self.hosts_file.is_some()
    }

    /// Returns the highest-priority source and its first hostname.
    pub fn info(&self) -> (Source, &str) {
        let (source, names) = if let Some(names) = &self.hosts_file {
            (Source::HostsFile, Some(names))
        } else if let Some(names) = &self.dhcp {
            (Source::Dhcp, Some(names))
        } else if let Some(names) = &self.rdns {
            (Source::Rdns, Some(names))
        } else if let Some(names) = &self.arp {
            (Source::Arp, Some(names))
        } else if self.whois.is_some() {
            (Source::Whois, None)
        } else {
            (Source::None, None)
        };

        (
            source,
            names
                .and_then(|items| items.first())
                .map_or("", String::as_str),
        )
    }

    /// Replaces the information from a hostname source.
    pub fn set_info(&mut self, source: Source, mut names: Vec<String>) {
        if names.len() == 1 && names[0].is_empty() {
            names.clear();
        }
        let value = Some(names);
        match source {
            Source::Arp => self.arp = value,
            Source::Rdns => self.rdns = value,
            Source::Dhcp => self.dhcp = value,
            Source::HostsFile => self.hosts_file = value,
            Source::None | Source::Whois | Source::Persistent => {}
        }
    }

    /// Stores cloned WHOIS information.
    pub fn set_whois(&mut self, info: WhoisInfo) {
        self.whois = Some(info);
    }

    /// Returns a clone of the WHOIS information, if present.
    pub fn whois(&self) -> Option<WhoisInfo> {
        self.whois.clone()
    }

    /// Clears one source.
    pub fn unset(&mut self, source: Source) {
        match source {
            Source::Whois => self.whois = None,
            Source::Arp => self.arp = None,
            Source::Rdns => self.rdns = None,
            Source::Dhcp => self.dhcp = None,
            Source::HostsFile => self.hosts_file = None,
            Source::None | Source::Persistent => {}
        }
    }

    /// Reports whether every runtime source is absent.
    pub fn is_empty(&self) -> bool {
        self.whois.is_none()
            && self.arp.is_none()
            && self.rdns.is_none()
            && self.dhcp.is_none()
            && self.hosts_file.is_none()
    }
}

/// Runtime client index keyed by IP address.
#[derive(Clone, Debug, Default)]
pub struct RuntimeIndex {
    clients: BTreeMap<Addr, RuntimeClient>,
}

impl RuntimeIndex {
    /// Returns a runtime client by exact IP address.
    pub fn client(&self, ip: &Addr) -> Option<&RuntimeClient> {
        self.clients.get(ip)
    }

    /// Creates or replaces a runtime client by address.
    pub fn add(&mut self, client: RuntimeClient) {
        self.clients.insert(client.ip.clone(), client);
    }

    /// Sets the WHOIS information of an address, creating an entry when
    /// necessary.
    pub fn set_whois(&mut self, ip: Addr, info: WhoisInfo) {
        self.clients
            .entry(ip.clone())
            .or_insert_with(|| RuntimeClient::new(ip))
            .set_whois(info);
    }

    /// Sets a source for an address, creating an entry when necessary.
    pub fn set_info(&mut self, ip: Addr, source: Source, names: Vec<String>) -> &RuntimeClient {
        let client = self
            .clients
            .entry(ip.clone())
            .or_insert_with(|| RuntimeClient::new(ip));
        client.set_info(source, names);
        client
    }

    /// Clears a source from every runtime client.
    pub fn clear_source(&mut self, source: Source) {
        for client in self.clients.values_mut() {
            client.unset(source);
        }
    }

    /// Removes entries with no information and returns the number removed.
    pub fn remove_empty(&mut self) -> usize {
        let before = self.clients.len();
        self.clients.retain(|_, client| !client.is_empty());
        before - self.clients.len()
    }

    /// Iterates runtime clients in address order.
    pub fn clients(&self) -> impl Iterator<Item = &RuntimeClient> {
        self.clients.values()
    }
}

#[cfg(test)]
mod tests {
    use agh_base::netip::Addr;

    use super::{RuntimeClient, RuntimeIndex, Source};
    use crate::whois::WhoisInfo;

    #[test]
    fn source_priority_matches_go_and_empty_present_source_is_distinct()
    -> Result<(), agh_base::Error> {
        let mut client = RuntimeClient::new(Addr::parse("192.0.2.1")?);
        assert_eq!(client.info(), (Source::None, ""));

        client.set_whois(WhoisInfo {
            orgname: "Example Org".to_owned(),
            ..WhoisInfo::default()
        });
        client.set_info(Source::Arp, vec!["arp.example".to_owned()]);
        client.set_info(Source::Rdns, vec!["rdns.example".to_owned()]);
        client.set_info(Source::Dhcp, vec!["dhcp.example".to_owned()]);
        client.set_info(Source::HostsFile, vec!["hosts.example".to_owned()]);
        assert_eq!(client.info(), (Source::HostsFile, "hosts.example"));

        client.unset(Source::HostsFile);
        assert_eq!(client.info(), (Source::Dhcp, "dhcp.example"));
        client.set_info(Source::Dhcp, vec![String::new()]);
        assert_eq!(client.info(), (Source::Dhcp, ""));
        assert!(!client.is_empty());

        client.unset(Source::Dhcp);
        assert_eq!(client.info(), (Source::Rdns, "rdns.example"));
        client.unset(Source::Rdns);
        assert_eq!(client.info(), (Source::Arp, "arp.example"));
        client.unset(Source::Arp);
        assert_eq!(client.info(), (Source::Whois, ""));
        assert_eq!(
            client.whois().map(|info| info.orgname),
            Some("Example Org".to_owned())
        );
        client.unset(Source::Whois);
        assert_eq!(client.info(), (Source::None, ""));

        Ok(())
    }

    #[test]
    fn runtime_index_clears_sources_and_removes_empty_clients() -> Result<(), agh_base::Error> {
        let mut index = RuntimeIndex::default();
        let ip = Addr::parse("192.0.2.1")?;
        index.set_info(ip.clone(), Source::Arp, vec!["arp.example".to_owned()]);
        index.set_info(ip.clone(), Source::Rdns, vec!["rdns.example".to_owned()]);
        index.clear_source(Source::Arp);
        assert_eq!(index.client(&ip).map(RuntimeClient::is_empty), Some(false));

        index.clear_source(Source::Rdns);
        assert_eq!(index.remove_empty(), 1);
        assert!(index.client(&ip).is_none());

        Ok(())
    }
}
