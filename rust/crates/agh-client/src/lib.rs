//! Persistent and runtime DNS client state from `internal/client`.

use std::collections::BTreeMap;

use agh_base::{
    Error,
    netip::{Addr, Prefix},
};

pub mod address_processor;
pub mod ipset;
pub mod runtime;
pub mod whois;

/// A persistent client and the identifiers used to match DNS requests to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistentClient {
    name: String,
    uid: String,
    ips: Vec<Addr>,
    subnets: Vec<Prefix>,
    macs: Vec<Vec<u8>>,
    client_ids: Vec<String>,
}

impl PersistentClient {
    /// Creates a client with no identifiers.
    pub fn new(name: impl Into<String>, uid: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            uid: uid.into(),
            ips: Vec::new(),
            subnets: Vec::new(),
            macs: Vec::new(),
            client_ids: Vec::new(),
        }
    }

    /// Parses and appends identifiers, then sorts each identifier category as
    /// Go's `Persistent.SetIDs` does.
    pub fn set_ids<I, S>(&mut self, ids: I) -> Result<(), Error>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for (index, id) in ids.into_iter().enumerate() {
            let id = id.as_ref();
            if id.is_empty() {
                return Err(Error::msg(format!(
                    "setting id: at index {index}: id: empty value"
                )));
            }

            if let Ok(ip) = Addr::parse(id) {
                self.ips.push(ip);
                continue;
            }
            if let Ok(subnet) = Prefix::parse(id) {
                self.subnets.push(subnet);
                continue;
            }
            if let Some(mac) = parse_mac(id) {
                self.macs.push(mac);
                continue;
            }
            if !valid_client_id(id) {
                return Err(Error::msg(format!("invalid clientid {id:?}")));
            }

            self.client_ids.push(id.to_ascii_lowercase());
        }

        self.ips.sort_by(Addr::cmp);
        self.subnets.sort_by(|left, right| {
            right
                .bits()
                .cmp(&left.bits())
                .then_with(|| left.addr().cmp(&right.addr()))
        });
        self.macs
            .sort_by(|left, right| left.as_slice().cmp(right.as_slice()));
        self.client_ids.sort();

        Ok(())
    }

    /// Returns identifiers grouped and sorted by IP, subnet, MAC, and client ID.
    pub fn identifiers(&self) -> Vec<String> {
        let mut identifiers = Vec::with_capacity(
            self.ips.len() + self.subnets.len() + self.macs.len() + self.client_ids.len(),
        );
        identifiers.extend(self.ips.iter().map(ToString::to_string));
        identifiers.extend(self.subnets.iter().map(ToString::to_string));
        identifiers.extend(self.macs.iter().map(|mac| format_mac(mac)));
        identifiers.extend(self.client_ids.iter().cloned());
        identifiers
    }

    /// Reports whether the two clients have identical normalized identifier sets.
    pub fn equal_ids(&self, other: &Self) -> bool {
        self.ips == other.ips
            && self.subnets == other.subnets
            && self.macs == other.macs
            && self.client_ids == other.client_ids
    }

    /// The persistent client's display name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The persistent client's unique identifier.
    pub fn uid(&self) -> &str {
        &self.uid
    }
}

/// Parameters accepted by `Storage.Find`, in its Go lookup priority order.
#[derive(Clone, Copy, Debug, Default)]
pub struct FindParams<'a> {
    /// A persistent ClientID.
    pub client_id: Option<&'a str>,
    /// A remote IP address, optionally with an IPv6 zone.
    pub remote_ip: Option<&'a Addr>,
    /// An exact subnet identifier.
    pub subnet: Option<Prefix>,
    /// A MAC address in a spelling accepted by Go's `net.ParseMAC`.
    pub mac: Option<&'a str>,
}

/// Minimal DHCP lookup boundary used by client storage.
pub trait DhcpMacByIp {
    /// Returns a lease MAC for `ip`, if a lease exists.
    fn mac_by_ip(&self, ip: &Addr) -> Option<Vec<u8>>;
}

/// Persistent client storage with the lookup and conflict rules from Go.
#[derive(Clone, Debug, Default)]
pub struct Storage {
    clients: BTreeMap<String, PersistentClient>,
}

impl Storage {
    /// Adds a client if its name, UID, and identifiers do not conflict.
    pub fn add(&mut self, client: PersistentClient) -> Result<(), Error> {
        validate_client(&client, true)?;
        if self.clients.values().any(|stored| stored.uid == client.uid) {
            return Err(Error::msg(format!(
                "another client uses the same uid as {:?}",
                client.name
            )));
        }
        self.check_conflicts(&client, None)?;
        self.clients.insert(client.name.clone(), client);
        Ok(())
    }

    /// Updates a stored client by its current name and keeps its UID.
    pub fn update(
        &mut self,
        current_name: &str,
        mut client: PersistentClient,
    ) -> Result<(), Error> {
        validate_client(&client, false)?;
        let Some(stored) = self.clients.get(current_name) else {
            return Err(Error::msg(format!("client {current_name:?} is not found")));
        };
        client.uid.clone_from(&stored.uid);
        self.check_conflicts(&client, Some(&stored.uid))?;
        self.clients.remove(current_name);
        self.clients.insert(client.name.clone(), client);
        Ok(())
    }

    /// Removes a persistent client by name.
    pub fn remove_by_name(&mut self, name: &str) -> bool {
        self.clients.remove(name).is_some()
    }

    /// Returns a persistent client using Go's `Find` precedence.
    pub fn find(&self, params: FindParams<'_>) -> Option<&PersistentClient> {
        if let Some(client) = params
            .client_id
            .and_then(|client_id| self.find_by_client_id(client_id))
        {
            return Some(client);
        }
        if let Some(client) = params.remote_ip.and_then(|ip| self.find_by_ip(ip)) {
            return Some(client);
        }
        if let Some(client) = params.subnet.and_then(|subnet| self.find_by_subnet(subnet)) {
            return Some(client);
        }
        if let Some(mac) = params.mac.and_then(parse_mac) {
            return self.find_by_mac(&mac);
        }
        None
    }

    /// Returns a persistent client by ClientID, IP address, or MAC text.
    pub fn find_by_id(&self, id: &str) -> Option<&PersistentClient> {
        self.find_by_client_id(id)
            .or_else(|| Addr::parse(id).ok().and_then(|ip| self.find_by_ip(&ip)))
            .or_else(|| parse_mac(id).and_then(|mac| self.find_by_mac(&mac)))
    }

    /// Returns a persistent client by exact IP, then by the most specific subnet.
    pub fn find_by_ip(&self, ip: &Addr) -> Option<&PersistentClient> {
        if let Some(client) = self
            .clients
            .values()
            .find(|client| client.ips.iter().any(|candidate| candidate == ip))
        {
            return Some(client);
        }

        let unzoned = ip.without_zone();
        self.clients
            .values()
            .filter_map(|client| {
                client
                    .subnets
                    .iter()
                    .copied()
                    .filter(|subnet| subnet.contains(unzoned.clone()))
                    .max_by_key(|subnet| subnet.bits())
                    .map(|subnet| (subnet.bits(), client))
            })
            .max_by_key(|(bits, _)| *bits)
            .map(|(_, client)| client)
    }

    /// Returns a persistent client by exact subnet identifier.
    pub fn find_by_subnet(&self, subnet: Prefix) -> Option<&PersistentClient> {
        self.clients
            .values()
            .find(|client| client.subnets.contains(&subnet))
    }

    /// Returns a persistent client by parsed hardware address bytes.
    pub fn find_by_mac(&self, mac: &[u8]) -> Option<&PersistentClient> {
        self.clients
            .values()
            .find(|client| client.macs.iter().any(|candidate| candidate == mac))
    }

    /// Implements `Storage.Find` with the DHCP lease fallback for remote IPs.
    pub fn find_with_dhcp<D: DhcpMacByIp>(
        &self,
        params: FindParams<'_>,
        dhcp: &D,
    ) -> Option<&PersistentClient> {
        if let Some(client) = params
            .client_id
            .and_then(|client_id| self.find_by_client_id(client_id))
        {
            return Some(client);
        }
        if let Some(client) = params.remote_ip.and_then(|ip| {
            self.find_by_ip(ip)
                .or_else(|| dhcp.mac_by_ip(ip).and_then(|mac| self.find_by_mac(&mac)))
        }) {
            return Some(client);
        }
        if let Some(client) = params.subnet.and_then(|subnet| self.find_by_subnet(subnet)) {
            return Some(client);
        }
        params
            .mac
            .and_then(parse_mac)
            .and_then(|mac| self.find_by_mac(&mac))
    }

    /// Implements `Storage.FindLoose`, including the DHCP MAC fallback.
    pub fn find_loose_with_dhcp<D: DhcpMacByIp>(
        &self,
        ip: &Addr,
        id: &str,
        dhcp: &D,
    ) -> Option<&PersistentClient> {
        self.find_by_id(id)
            .or_else(|| dhcp.mac_by_ip(ip).and_then(|mac| self.find_by_mac(&mac)))
            .or_else(|| self.find_by_ip_without_zone(ip))
    }

    /// Returns a client by IP after removing zones from the query and stored IDs.
    pub fn find_by_ip_without_zone(&self, ip: &Addr) -> Option<&PersistentClient> {
        if !ip.is_valid() {
            return None;
        }
        let unzoned = ip.without_zone();
        self.clients.values().find(|client| {
            client
                .ips
                .iter()
                .any(|candidate| candidate.without_zone() == unzoned)
        })
    }

    /// The number of stored persistent clients.
    pub fn size(&self) -> usize {
        self.clients.len()
    }

    /// Iterates clients in name order.
    pub fn range_by_name(&self) -> impl Iterator<Item = &PersistentClient> {
        self.clients.values()
    }

    fn find_by_client_id(&self, id: &str) -> Option<&PersistentClient> {
        self.clients
            .values()
            .find(|client| client.client_ids.iter().any(|candidate| candidate == id))
    }

    fn check_conflicts(
        &self,
        candidate: &PersistentClient,
        ignored_uid: Option<&str>,
    ) -> Result<(), Error> {
        let clients = self
            .clients
            .values()
            .filter(|stored| Some(stored.uid.as_str()) != ignored_uid);

        for stored in clients {
            if stored.name == candidate.name {
                return Err(Error::msg(format!(
                    "another client uses the same name {:?}",
                    stored.name
                )));
            }
        }
        for stored in self
            .clients
            .values()
            .filter(|stored| Some(stored.uid.as_str()) != ignored_uid)
        {
            if let Some(id) = candidate
                .client_ids
                .iter()
                .find(|id| stored.client_ids.contains(id))
            {
                return Err(Error::msg(format!(
                    "another client {:?} uses the same ClientID {:?}",
                    stored.name, id
                )));
            }
        }
        for stored in self
            .clients
            .values()
            .filter(|stored| Some(stored.uid.as_str()) != ignored_uid)
        {
            if let Some(ip) = candidate.ips.iter().find(|ip| stored.ips.contains(ip)) {
                return Err(Error::msg(format!(
                    "another client {:?} uses the same IP {:?}",
                    stored.name,
                    ip.to_string()
                )));
            }
        }
        for stored in self
            .clients
            .values()
            .filter(|stored| Some(stored.uid.as_str()) != ignored_uid)
        {
            if let Some(subnet) = candidate
                .subnets
                .iter()
                .find(|subnet| stored.subnets.contains(subnet))
            {
                return Err(Error::msg(format!(
                    "another client {:?} uses the same subnet {:?}",
                    stored.name,
                    subnet.to_string()
                )));
            }
        }
        for stored in self
            .clients
            .values()
            .filter(|stored| Some(stored.uid.as_str()) != ignored_uid)
        {
            if let Some(mac) = candidate.macs.iter().find(|mac| stored.macs.contains(mac)) {
                return Err(Error::msg(format!(
                    "another client {:?} uses the same MAC {}",
                    stored.name,
                    format_mac(mac)
                )));
            }
        }

        Ok(())
    }
}

fn validate_client(client: &PersistentClient, require_uid: bool) -> Result<(), Error> {
    if client.name.is_empty() {
        Err(Error::msg("empty name"))
    } else if client.ips.is_empty()
        && client.subnets.is_empty()
        && client.macs.is_empty()
        && client.client_ids.is_empty()
    {
        Err(Error::msg("id required"))
    } else if client.uid.is_empty() && require_uid {
        Err(Error::msg("uid required"))
    } else {
        Ok(())
    }
}

fn valid_client_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

fn parse_mac(id: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    if id.len() < 12 {
        return None;
    }

    if id
        .as_bytes()
        .get(2)
        .is_some_and(|byte| matches!(*byte, b':' | b'-'))
    {
        let separator = char::from(id.as_bytes()[2]);
        let groups: Vec<_> = id.split(separator).collect();
        if !matches!(groups.len(), 6 | 8 | 20) || groups.iter().any(|group| group.len() != 2) {
            return None;
        }
        for group in groups {
            bytes.push(parse_hex_byte(group.as_bytes())?);
        }
    } else if id.as_bytes().get(4) == Some(&b'.') {
        let groups: Vec<_> = id.split('.').collect();
        if !matches!(groups.len(), 3 | 4 | 10) || groups.iter().any(|group| group.len() != 4) {
            return None;
        }
        for group in groups {
            for pair in group.as_bytes().chunks_exact(2) {
                bytes.push(parse_hex_byte(pair)?);
            }
        }
    } else {
        if !matches!(id.len(), 12 | 16 | 40) {
            return None;
        }
        for pair in id.as_bytes().chunks_exact(2) {
            bytes.push(parse_hex_byte(pair)?);
        }
    }

    Some(bytes)
}

fn parse_hex_byte(pair: &[u8]) -> Option<u8> {
    let [high, low] = pair else {
        return None;
    };
    Some(hex(*high)? * 16 + hex(*low)?)
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn format_mac(mac: &[u8]) -> String {
    let mut out = String::with_capacity(mac.len() * 3 - 1);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (index, byte) in mac.iter().enumerate() {
        if index > 0 {
            out.push(':');
        }
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{format_mac, parse_mac};

    #[test]
    fn mac_byte_order_and_format_match_go() {
        let short = parse_mac("00:11:22:33:44:55").unwrap_or_default();
        let long = parse_mac("00:11:22:33:44:55:66:77").unwrap_or_default();

        assert!(short.as_slice() < long.as_slice());
        assert_eq!(format_mac(&long), "00:11:22:33:44:55:66:77");
    }
}
