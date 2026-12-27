//! The DHCPv4 server of `internal/dhcpd`.

mod options;
mod packet;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::Arc;

use agh_base::netutil::validate_hostname;
use agh_json::Time;
use parking_lot::Mutex;

use crate::config::{V4ServerConf, validate_legacy_v4};
use crate::hostname::normalize_hostname;
use crate::{Error, Lease, Notify, Result};
use options::Explicit;
use packet::{Packet, Reply};

const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const DECLINE: u8 = 4;
const ACK: u8 = 5;
const NAK: u8 = 6;
const RELEASE: u8 = 7;
const DEFAULT_LEASE_SECONDS: u32 = 86_400;

/// DHCPv4 configuration of a server that passed validation.
#[derive(Clone, Debug)]
pub struct LegacyV4Config {
    pub gateway_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub range_start: Ipv4Addr,
    pub range_end: Ipv4Addr,
    /// The first address of the interface: the server identifier.
    pub server_ip: Ipv4Addr,
    /// Zero means one day.
    pub lease_duration_seconds: u32,
    pub options: Vec<String>,
}

/// Where a DHCPv4 reply goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    /// A UDP datagram. Broadcasts are also repeated to the subnet broadcast.
    Udp(SocketAddrV4),
    /// An Ethernet frame to the client, plus a broadcast copy of the datagram.
    Unicast { mac: Vec<u8>, yiaddr: Ipv4Addr },
}

/// Probes an address before it is offered. Returns false on a conflict.
pub type ConflictProbe = Box<dyn FnMut(Ipv4Addr) -> bool + Send>;

/// The DISCOVER that looks for other servers, as `aghnet` sends it.
pub(crate) fn discovery(mac: &[u8], xid: [u8; 4], hostname: &str) -> Vec<u8> {
    packet::discovery(mac, xid, hostname)
}

/// Whether `data` is an answer to [`discovery`] from a server.
pub(crate) fn is_offer(data: &[u8], mac: &[u8], xid: [u8; 4]) -> bool {
    Packet::parse(data).is_ok_and(|p| {
        p.op == 2 && p.htype == 1 && p.chaddr == mac && p.xid == xid && p.options.contains_key(&53)
    })
}

/// Whether the bytes are a DHCPv4 message, for the DHCPv6 option that holds one.
pub(crate) fn parses(data: &[u8]) -> bool {
    Packet::parse(data).is_ok()
}

type Shared = Arc<Mutex<Lease>>;
pub(crate) type Events = Vec<(Notify, Option<Vec<Lease>>)>;

/// The server. Without a configuration it rejects every change, like the Go
/// server whose configuration did not validate.
pub struct LegacyV4Server {
    config: Option<LegacyV4Config>,
    dns_ips: Vec<Ipv4Addr>,
    /// Leases in order; the same lease may be listed twice, as in Go.
    leases: Vec<Shared>,
    hosts: HashMap<String, Shared>,
    ips: HashMap<IpAddr, Shared>,
    used: HashSet<u32>,
    implicit: BTreeMap<u8, Vec<u8>>,
    explicit: Explicit,
    probe: ConflictProbe,
    pub(crate) events: Events,
}

impl LegacyV4Server {
    /// Creates a configured server and loads `leases` into it.
    pub fn new(config: LegacyV4Config, leases: Vec<Lease>) -> Result<Self> {
        let conf = V4ServerConf {
            gateway_ip: Some(config.gateway_ip.into()),
            subnet_mask: Some(config.subnet_mask.into()),
            range_start: Some(config.range_start.into()),
            range_end: Some(config.range_end.into()),
        };
        validate_legacy_v4(Some(&conf))?;

        let mut server = Self::unconfigured();
        server.implicit = options::implicit(config.gateway_ip, config.subnet_mask);
        for (code, value) in config
            .options
            .iter()
            .filter_map(|o| options::parse_option(o))
        {
            server.explicit.insert(code, value);
            server.implicit.remove(&code);
        }
        let server_ip = config.server_ip;
        server.config = Some(config);
        server.set_dns_ips(vec![server_ip]);
        server.reset_leases(leases, Time::default());

        Ok(server)
    }

    /// The server whose configuration is missing or invalid.
    pub fn unconfigured() -> Self {
        Self {
            config: None,
            dns_ips: Vec::new(),
            leases: Vec::new(),
            hosts: HashMap::new(),
            ips: HashMap::new(),
            used: HashSet::new(),
            implicit: BTreeMap::new(),
            explicit: BTreeMap::new(),
            probe: Box::new(|_| true),
            events: Vec::new(),
        }
    }

    pub fn config(&self) -> Option<&LegacyV4Config> {
        self.config.as_ref()
    }

    /// Sets the addresses of the interface; the first one identifies the
    /// server and all of them are offered as DNS servers.
    pub fn set_dns_ips(&mut self, ips: Vec<Ipv4Addr>) {
        let (Some(first), Some(config)) = (ips.first(), self.config.as_mut()) else {
            return;
        };
        config.server_ip = *first;
        if !self.explicit.contains_key(&6) {
            let data = ips.iter().flat_map(|ip| ip.octets()).collect();
            self.implicit.insert(6, data);
        }
        self.dns_ips = ips;
    }

    /// Sets the ICMP conflict check. Without one every address is free.
    pub fn set_probe(&mut self, probe: ConflictProbe) {
        self.probe = probe;
    }

    fn lease_seconds(&self) -> u32 {
        match self.config.as_ref().map(|c| c.lease_duration_seconds) {
            Some(0) | None => DEFAULT_LEASE_SECONDS,
            Some(seconds) => seconds,
        }
    }

    fn offset(&self, ip: IpAddr) -> Option<u32> {
        let config = self.config.as_ref()?;
        let IpAddr::V4(ip) = ip else {
            return None;
        };
        let start = u32::from(config.range_start);
        let end = u32::from(config.range_end);
        (start..=end)
            .contains(&u32::from(ip))
            .then(|| u32::from(ip) - start)
    }

    fn in_subnet(&self, ip: IpAddr) -> bool {
        let (Some(config), IpAddr::V4(ip)) = (self.config.as_ref(), ip) else {
            return false;
        };
        let mask = u32::from(config.subnet_mask);
        // `net.IPMask.Size` is zero for a mask that is not contiguous.
        let prefix = if mask.leading_ones() == mask.count_ones() {
            mask
        } else {
            0
        };

        u32::from(ip) & prefix == u32::from(config.gateway_ip) & prefix
    }

    fn subnet_text(&self) -> String {
        self.config.as_ref().map_or_else(String::new, |c| {
            let mask = u32::from(c.subnet_mask);
            let bits = if mask.leading_ones() == mask.count_ones() {
                mask.leading_ones()
            } else {
                0
            };
            format!("{}/{bits}", c.gateway_ip)
        })
    }

    /// `ResetLeases`: drops everything and adds `leases` again.
    pub fn reset_leases(&mut self, leases: Vec<Lease>, _now: Time) {
        if self.config.is_none() {
            return;
        }
        self.used.clear();
        self.hosts.clear();
        self.ips.clear();
        self.leases.clear();
        for mut lease in leases {
            if !lease.is_static {
                lease.hostname = valid_hostname_for_client(lease.hostname.as_bytes(), lease.ip);
            }
            // Go logs a lease that cannot be added and goes on.
            let _ = self.add_lease(Arc::new(Mutex::new(lease)));
        }
    }

    fn add_lease(&mut self, shared: Shared) -> Result<()> {
        let lease = shared.lock().clone();
        let offset = self.offset(lease.ip);
        if lease.is_static {
            if !self.in_subnet(lease.ip) {
                return Err(invalid(format!(
                    "subnet {} does not contain the ip \"{}\"",
                    self.subnet_text(),
                    lease.ip
                )));
            }
        } else if offset.is_none() {
            return Err(invalid(format!(
                "lease {} ({}) out of range, not adding",
                lease.ip,
                agh_base::netutil::format_mac(&lease.mac)
            )));
        }
        if !lease.hostname.is_empty() {
            if self.hosts.contains_key(&lease.hostname) {
                return Err(invalid("hostname: duplicated value"));
            }
            self.hosts.insert(lease.hostname, shared.clone());
        }
        self.ips.insert(lease.ip, shared.clone());
        self.leases.push(shared);
        // A static lease outside the range takes the first offset.
        self.used.insert(offset.unwrap_or(0));

        Ok(())
    }

    fn remove_at(&mut self, index: usize) {
        if index >= self.leases.len() {
            return;
        }
        let shared = self.leases.remove(index);
        let lease = shared.lock();
        if let Some(offset) = self.offset(lease.ip) {
            self.used.remove(&offset);
        }
        self.hosts.remove(&lease.hostname);
        self.ips.remove(&lease.ip);
    }

    /// `rmDynamicLease`, including that the entry after a removed one is not
    /// matched and that the loop runs over the original length.
    fn remove_dynamic(&mut self, mac: &[u8], ip: IpAddr, hostname: &str) -> Result<()> {
        let mut snapshot = self.leases.clone();
        let original = snapshot.len();
        for i in 0..original {
            let mut current = snapshot[i].clone();
            let (matches, is_static) = {
                let lease = current.lock();
                (lease.mac == mac || lease.ip == ip, lease.is_static)
            };
            if matches {
                if is_static {
                    return Err(invalid("static lease already exists"));
                }
                self.remove_at(i);
                // Go's `append` shifts the array that the loop reads.
                let kept = self.leases.len();
                snapshot[..kept].clone_from_slice(&self.leases);
                if i == self.leases.len() {
                    break;
                }
                let Some(next) = self.leases.get(i) else {
                    continue;
                };
                current = next.clone();
            }
            let mut lease = current.lock();
            if !is_static && lease.hostname == hostname {
                lease.hostname.clear();
            }
        }

        Ok(())
    }

    fn remove_lease(&mut self, target: &Lease) -> Result<()> {
        if self.leases.is_empty() {
            return Ok(());
        }
        for (i, shared) in self.leases.iter().enumerate() {
            let lease = shared.lock().clone();
            if lease.ip == target.ip {
                if lease.mac != target.mac || lease.hostname != target.hostname {
                    return Err(invalid(format!(
                        "lease for ip {} is different: {}",
                        target.ip,
                        go_fields(&lease)
                    )));
                }
                self.remove_at(i);

                return Ok(());
            }
        }

        Err(invalid("lease not found"))
    }

    fn find_lease(&self, mac: &[u8]) -> Option<Shared> {
        self.leases.iter().find(|l| l.lock().mac == mac).cloned()
    }

    /// `GetLeases`: active dynamic and static leases.
    pub fn leases(&self, now: Time, dynamic: bool, statics: bool) -> Vec<Lease> {
        let mut out = Vec::new();
        for shared in &self.leases {
            let lease = shared.lock();
            let blocklisted = !lease.mac.is_empty() && lease.mac.iter().all(|b| *b == 0);
            if (dynamic && after(lease.expiry, now) && !blocklisted) || (statics && lease.is_static)
            {
                out.push(lease.clone());
            }
        }

        out
    }

    /// The leases to persist, which include offers and blocked addresses.
    pub(crate) fn stored(&self) -> Vec<Lease> {
        self.leases.iter().map(|l| l.lock().clone()).collect()
    }

    fn active(shared: Option<&Shared>, now: Time) -> Option<Lease> {
        let lease = shared?.lock();

        (lease.is_static || after(lease.expiry, now)).then(|| lease.clone())
    }

    pub fn host_by_ip(&self, ip: IpAddr, now: Time) -> String {
        Self::active(self.ips.get(&ip), now).map_or_else(String::new, |l| l.hostname)
    }

    pub fn ip_by_host(&self, host: &str, now: Time) -> Option<IpAddr> {
        Self::active(self.hosts.get(host), now).map(|l| l.ip)
    }

    pub fn mac_by_ip(&self, ip: IpAddr, now: Time) -> Option<Vec<u8>> {
        if !ip.is_ipv4() {
            return None;
        }

        Self::active(self.ips.get(&ip), now).map(|l| l.mac)
    }

    fn notify(&mut self, what: Notify) {
        self.events.push((what, None));
    }

    /// `AddStaticLease`.
    pub fn add_static_lease(&mut self, lease: Lease) -> Result<()> {
        self.add_static(lease)
            .map_err(|e| annotate("dhcpv4: adding static lease", e))?;
        self.notify(Notify::Store);
        self.notify(Notify::AddedStatic);

        Ok(())
    }

    fn add_static(&mut self, mut lease: Lease) -> Result<()> {
        let Some(config) = self.config.as_ref() else {
            return Err(invalid("server is unconfigured"));
        };
        lease.ip = lease.ip.to_canonical();
        if !lease.ip.is_ipv4() {
            return Err(invalid(format!(
                "invalid IP \"{}\": only IPv4 is supported",
                lease.ip
            )));
        } else if IpAddr::V4(config.gateway_ip) == lease.ip {
            return Err(invalid(format!(
                "can't assign the gateway IP \"{}\" to the lease",
                lease.ip
            )));
        }
        lease.is_static = true;
        agh_base::netutil::validate_mac(&lease.mac)?;
        if !lease.hostname.is_empty() {
            let hostname = normalize_hostname(&lease.hostname)?;
            validate_hostname(&hostname).map_err(|e| annotate("validating hostname", e.into()))?;
            lease.hostname = hostname;
        }

        let who = format!(
            "{} ({})",
            lease.ip,
            agh_base::netutil::format_mac(&lease.mac)
        );
        self.remove_dynamic(&lease.mac, lease.ip, &lease.hostname)
            .map_err(|e| annotate(&format!("removing dynamic leases for {who}"), e))?;
        self.add_lease(Arc::new(Mutex::new(lease)))
            .map_err(|e| annotate(&format!("adding static lease for {who}"), e))
    }

    /// `UpdateStaticLease`.
    pub fn update_static_lease(&mut self, lease: Lease) -> Result<()> {
        self.update_static(lease)
            .map_err(|e| annotate("dhcpv4: updating static lease", e))?;
        self.notify(Notify::Store);
        self.notify(Notify::RemovedStatic);

        Ok(())
    }

    fn update_static(&mut self, mut lease: Lease) -> Result<()> {
        let mac = agh_base::netutil::format_mac(&lease.mac);
        let Some(found) = self.find_lease(&lease.mac) else {
            return Err(invalid(format!("can't find lease {mac}")));
        };
        let hostname = normalize_hostname(&lease.hostname)?;
        if !hostname.is_empty() {
            validate_hostname(&hostname).map_err(|e| annotate("hostname", e.into()))?;
            if self
                .hosts
                .get(&hostname)
                .is_some_and(|d| d.lock().mac != lease.mac)
            {
                return Err(invalid("hostname: duplicated value"));
            }
        }
        lease.hostname = hostname;
        if self
            .ips
            .get(&lease.ip)
            .is_some_and(|d| d.lock().mac != lease.mac)
        {
            return Err(invalid("ip address: duplicated value"));
        }
        if self
            .config
            .as_ref()
            .is_some_and(|c| IpAddr::V4(c.gateway_ip) == lease.ip)
        {
            return Err(invalid(format!(
                "can't assign the gateway IP \"{}\" to the lease",
                lease.ip
            )));
        }
        if !self.in_subnet(lease.ip) {
            return Err(invalid(format!(
                "subnet {} does not contain the ip \"{}\"",
                self.subnet_text(),
                lease.ip
            )));
        }

        let who = format!("{} ({mac})", lease.ip);
        let old = found.lock().clone();
        self.remove_lease(&old)
            .map_err(|e| annotate(&format!("removing previous lease for {who}"), e))?;
        self.add_lease(Arc::new(Mutex::new(lease)))
            .map_err(|e| annotate(&format!("adding updated static lease for {who}"), e))
    }

    /// `RemoveStaticLease`.
    pub fn remove_static_lease(&mut self, lease: &Lease) -> Result<()> {
        let remove = |server: &mut Self| {
            if server.config.is_none() {
                return Err(invalid("server is unconfigured"));
            }
            if !lease.ip.is_ipv4() {
                return Err(invalid("invalid IP"));
            }
            agh_base::netutil::validate_mac(&lease.mac)
                .map_err(|e| annotate("validating lease", e.into()))?;
            server.remove_lease(lease)
        };
        remove(self).map_err(|e| annotate("dhcpv4", e))?;
        self.notify(Notify::Store);
        self.notify(Notify::RemovedStatic);

        Ok(())
    }

    fn next_free(&self) -> Option<Ipv4Addr> {
        let config = self.config.as_ref()?;
        let start = u32::from(config.range_start);
        let span = u32::from(config.range_end).checked_sub(start)?;
        let offset = (0..=span).find(|offset| !self.used.contains(offset))?;

        Some(Ipv4Addr::from(start + offset))
    }

    fn reserve(&mut self, mac: &[u8], now: Time) -> Option<Shared> {
        let Some(ip) = self.next_free() else {
            let expired = self
                .leases
                .iter()
                .find(|l| {
                    let lease = l.lock();
                    !lease.is_static && after(now, lease.expiry)
                })?
                .clone();
            {
                // `copy` keeps the length of the old address.
                let mut lease = expired.lock();
                let len = lease.mac.len().min(mac.len());
                lease.mac[..len].copy_from_slice(&mac[..len]);
            }

            return Some(expired);
        };
        let shared = Arc::new(Mutex::new(Lease {
            zone: String::new(),
            ip: ip.into(),
            expiry: Time::default(),
            hostname: String::new(),
            mac: mac.to_vec(),
            is_static: false,
        }));
        self.add_lease(shared.clone()).ok()?;

        Some(shared)
    }

    /// `allocateLease`: blocks addresses that answer the probe.
    fn allocate(&mut self, mac: &[u8], now: Time) -> Option<Shared> {
        loop {
            let shared = self.reserve(mac, now)?;
            let IpAddr::V4(ip) = shared.lock().ip else {
                return None;
            };
            if (self.probe)(ip) {
                return Some(shared);
            }
            let mut lease = shared.lock();
            lease.mac = vec![0; 6];
            lease.hostname.clear();
            lease.expiry = expiry(now, self.lease_seconds());
        }
    }

    fn commit(&mut self, shared: &Shared, hostname: &[u8], now: Time) {
        let (ip, previous) = {
            let lease = shared.lock();
            (lease.ip, lease.hostname.clone())
        };
        let mut hostname = valid_hostname_for_client(hostname, ip);
        if self.hosts.contains_key(&hostname) {
            hostname = if previous.is_empty() {
                generated_hostname(ip)
            } else {
                previous.clone()
            };
        }
        {
            let mut lease = shared.lock();
            lease.hostname.clone_from(&hostname);
            lease.expiry = expiry(now, self.lease_seconds());
        }
        if !previous.is_empty() && previous != hostname {
            self.hosts.remove(&previous);
        }
        if !hostname.is_empty() {
            self.hosts.insert(hostname, shared.clone());
        }
        self.ips.insert(ip, shared.clone());
    }

    /// Handles one datagram and returns the reply payload, if any.
    pub fn handle_packet(&mut self, data: &[u8], now: Time) -> Result<Option<Vec<u8>>> {
        let peer = SocketAddrV4::new(Ipv4Addr::BROADCAST, 68);

        Ok(self.handle(data, peer, now)?.map(|(_, payload)| payload))
    }

    /// Handles one datagram from `peer`, like `packetHandler` and `send`.
    pub fn handle(
        &mut self,
        data: &[u8],
        peer: SocketAddrV4,
        now: Time,
    ) -> Result<Option<(Destination, Vec<u8>)>> {
        let request = Packet::parse(data)?;
        let kind = request.message_type();
        if self.config.is_none()
            || !matches!(kind, DISCOVER | REQUEST | DECLINE | RELEASE)
            || !matches!(request.chaddr.len(), 6 | 8)
        {
            return Ok(None);
        }
        let mut reply = request.reply();
        let Some(server_ip) = self.config.as_ref().map(|c| c.server_ip) else {
            return Ok(None);
        };
        reply.options.insert(54, server_ip.octets().to_vec());

        let mac = request.chaddr.as_slice();
        let outcome = match kind {
            DISCOVER => Some(self.discover(mac, &mut reply, now)),
            REQUEST => self.request(&request, &mut reply, now),
            DECLINE => Some(self.decline(&request, &mut reply, now)),
            _ => Some(self.release(&request, &mut reply)),
        };
        match outcome {
            None => return Ok(None),
            Some(false) => {
                reply.options.insert(53, vec![NAK]);
            }
            Some(true) => self.update_options(&request, &mut reply),
        }

        let is_nak = reply.options.get(&53).is_some_and(|v| v == &[NAK]);
        let destination = if !request.giaddr.is_unspecified() {
            if is_nak {
                reply.flags |= 0x8000;
            }
            Destination::Udp(SocketAddrV4::new(request.giaddr, 67))
        } else if is_nak {
            Destination::Udp(peer)
        } else if !request.ciaddr.is_unspecified() {
            Destination::Udp(SocketAddrV4::new(request.ciaddr, 68))
        } else if !request.is_broadcast() {
            Destination::Unicast {
                mac: mac.to_vec(),
                yiaddr: reply.yiaddr,
            }
        } else {
            Destination::Udp(peer)
        };

        Ok(Some((destination, reply.to_bytes())))
    }

    /// Returns false for a NAK.
    fn discover(&mut self, mac: &[u8], reply: &mut Reply, now: Time) -> bool {
        let found = self.find_lease(mac).or_else(|| self.allocate(mac, now));
        self.notify(Notify::Store);
        let Some(IpAddr::V4(ip)) = found.map(|l| l.lock().ip) else {
            return false;
        };
        reply.options.insert(53, vec![OFFER]);
        reply.yiaddr = ip;

        true
    }

    /// `checkLease`: the lease of `mac` for `ip`, or whether it has another.
    fn check_lease(&self, mac: &[u8], ip: Ipv4Addr) -> (Option<Shared>, bool) {
        match self.find_lease(mac) {
            Some(shared) if shared.lock().ip == IpAddr::V4(ip) => (Some(shared), false),
            Some(_) => (None, true),
            None => (None, false),
        }
    }

    /// Returns `None` to stay silent and false for a NAK.
    fn request(&mut self, request: &Packet, reply: &mut Reply, now: Time) -> Option<bool> {
        let selected = request.option_ipv4(50);
        let server_id = request.option_ipv4(54).filter(|ip| !ip.is_unspecified());
        let requested = selected.filter(|ip| !ip.is_unspecified());
        let ciaddr = request.ciaddr;
        let mac = request.chaddr.as_slice();

        let found = if let Some(server_id) = server_id {
            // SELECTING.
            if Some(server_id) != self.config.as_ref().map(|c| c.server_ip)
                || !ciaddr.is_unspecified()
            {
                return None;
            }
            match self.check_lease(mac, selected?) {
                (Some(lease), _) => lease,
                // A mismatch and a missing reservation are both answered.
                (None, _) => return Some(false),
            }
        } else if let Some(ip) = requested {
            // INIT-REBOOT.
            if !ciaddr.is_unspecified() {
                return None;
            }
            if !self.in_subnet(ip.into()) {
                return Some(false);
            }
            match self.check_lease(mac, ip) {
                (Some(lease), _) => lease,
                (None, true) => return Some(false),
                (None, false) => return None,
            }
        } else {
            // RENEWING or REBINDING.
            if ciaddr.is_unspecified() {
                return None;
            }
            match self.check_lease(mac, ciaddr) {
                (Some(lease), _) => lease,
                (None, true) => return Some(false),
                (None, false) => return None,
            }
        };

        reply.options.insert(53, vec![ACK]);
        let mut hostname = request.option(12).unwrap_or_default();
        while let [rest @ .., 0] = hostname {
            hostname = rest;
        }
        let wants_hostname =
            !hostname.is_empty() || request.option(55).is_some_and(|list| list.contains(&12));

        let (is_static, static_name) = {
            let lease = found.lock();
            (lease.is_static, lease.hostname.clone())
        };
        if is_static {
            if !static_name.is_empty() {
                let mut data = vec![0x03, 0xff, 0xff];
                data.extend_from_slice(static_name.as_bytes());
                reply.options.insert(81, data);
            }
        } else {
            self.commit(&found, hostname, now);
            if wants_hostname {
                reply
                    .options
                    .insert(12, found.lock().hostname.clone().into_bytes());
            }
        }
        if let IpAddr::V4(ip) = found.lock().ip {
            reply.yiaddr = ip;
        }
        self.notify(Notify::Added);
        self.notify(Notify::Store);

        Some(true)
    }

    /// Returns false for a NAK.
    fn decline(&mut self, request: &Packet, reply: &mut Reply, now: Time) -> bool {
        // Go stores the database before it changes the leases.
        let before = self.stored();
        self.events.push((Notify::Store, Some(before)));

        let mac = request.chaddr.as_slice();
        let ip = IpAddr::V4(request.option_ipv4(50).unwrap_or(request.ciaddr));
        let Some(old) = self
            .leases
            .iter()
            .find(|shared| {
                let lease = shared.lock();
                lease.mac == mac && lease.ip == ip
            })
            .cloned()
        else {
            return true;
        };
        // Keep the shared lease, not a clone: Go can mutate the selected lease
        // while removing an earlier duplicate-IP dynamic lease.
        let old_data = old.lock().clone();
        if self
            .remove_dynamic(&old_data.mac, old_data.ip, &old_data.hostname)
            .is_err()
        {
            return false;
        }
        let Some(new) = self.allocate(mac, now) else {
            reply.options.insert(53, vec![ACK]);
            return true;
        };
        let hostname = old.lock().hostname.clone();
        {
            let mut lease = new.lock();
            lease.hostname = hostname;
            lease.expiry = expiry(now, self.lease_seconds());
        }
        // The lease is added a second time, as in Go.
        if self.add_lease(new.clone()).is_err() {
            return false;
        }
        if let IpAddr::V4(ip) = new.lock().ip {
            reply.yiaddr = ip;
        }
        reply.options.insert(53, vec![ACK]);

        true
    }

    /// Returns false for a NAK.
    fn release(&mut self, request: &Packet, reply: &mut Reply) -> bool {
        let mac = request.chaddr.as_slice();
        let ip = IpAddr::V4(request.option_ipv4(50).unwrap_or(request.ciaddr));
        let mut ok = true;
        let mut snapshot = self.leases.clone();
        for i in 0..snapshot.len() {
            let found = snapshot[i].lock().clone();
            if found.mac != mac || found.ip != ip {
                continue;
            }
            if self
                .remove_dynamic(&found.mac, found.ip, &found.hostname)
                .is_err()
            {
                ok = false;
                break;
            }
            // Mirror the removal in the array the loop reads.
            let kept = self.leases.len();
            snapshot[..kept].clone_from_slice(&self.leases);
        }
        self.notify(Notify::Store);
        if ok {
            reply.options.insert(53, vec![ACK]);
        }

        ok
    }

    fn update_options(&self, request: &Packet, reply: &mut Reply) {
        reply
            .options
            .insert(51, self.lease_seconds().to_be_bytes().to_vec());
        for code in request.option(55).unwrap_or_default() {
            if let Some(value) = self.implicit.get(code) {
                reply.options.insert(*code, value.clone());
            }
        }
        for (&code, value) in &self.explicit {
            match value {
                Some(value) => {
                    reply.options.insert(code, value.clone());
                }
                None => {
                    reply.options.remove(&code);
                }
            }
        }
    }
}

fn invalid(message: impl Into<String>) -> Error {
    Error::Validation(message.into())
}

fn annotate(prefix: &str, err: Error) -> Error {
    Error::Validation(format!("{prefix}: {err}"))
}

/// `validHostnameForClient`.
fn valid_hostname_for_client(hostname: &[u8], ip: IpAddr) -> String {
    let mut name = normalize_hostname(&String::from_utf8_lossy(hostname)).unwrap_or_default();
    if name.is_empty() {
        name = generated_hostname(ip);
    }
    if validate_hostname(&name).is_err() {
        name.clear();
    }

    name
}

fn generated_hostname(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.to_string().replace('.', "-"),
        IpAddr::V6(ip) => ip.segments().map(|s| format!("{s:04x}")).join("-"),
    }
}

fn expiry(now: Time, seconds: u32) -> Time {
    Time {
        unix: now.unix.saturating_add(i64::from(seconds)),
        ..now
    }
}

fn after(a: Time, b: Time) -> bool {
    (a.unix, a.nanos) > (b.unix, b.nanos)
}

/// `fmt.Sprintf("%+v", lease)`. The zone name is only known for UTC.
fn go_fields(lease: &Lease) -> String {
    let stamp = lease.expiry.to_rfc3339_nano();
    let (date, rest) = stamp.split_once('T').unwrap_or((&stamp, ""));
    let (clock, zone) = rest.split_at(rest.find(['Z', '+', '-']).unwrap_or(rest.len()));
    let zone = if zone == "Z" {
        "+0000 UTC".to_owned()
    } else {
        let offset = zone.replace(':', "");
        format!("{offset} {}", offset.trim_end_matches("00"))
    };

    format!(
        "&{{IP:{} Expiry:{date} {clock} {zone} Hostname:{} HWAddr:{} IsStatic:{}}}",
        lease.ip,
        lease.hostname,
        agh_base::netutil::format_mac(&lease.mac),
        lease.is_static,
    )
}
