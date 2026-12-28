//! The DHCPv6 server of `internal/dhcpd`.

mod parse;

use std::net::{IpAddr, Ipv6Addr};

use agh_json::Time;

use crate::{Error, Lease, Notify, Result};
use parse::{CLIENT_ID, FQDN, IA_ADDRESS, IA_NA, ORO, SERVER_ID};

const SOLICIT: u8 = 1;
const ADVERTISE: u8 = 2;
const REQUEST: u8 = 3;
const CONFIRM: u8 = 4;
const RENEW: u8 = 5;
const REBIND: u8 = 6;
const REPLY: u8 = 7;
const RELEASE: u8 = 8;
const DECLINE: u8 = 9;
const INFORMATION_REQUEST: u8 = 11;
const RAPID_COMMIT: u16 = 14;
const STATUS_CODE: u16 = 13;
const DNS_SERVERS: u16 = 23;
const DEFAULT_LEASE_SECONDS: u32 = 86_400;
const SECOND: i64 = 1_000_000_000;

/// DHCPv6 configuration of an enabled server.
#[derive(Clone, Debug)]
pub struct LegacyV6Config {
    pub range_start: Ipv6Addr,
    /// Zero means one day.
    pub lease_duration_seconds: u32,
    /// The DUID that identifies the server.
    pub server_id: Vec<u8>,
    pub dns_server: Ipv6Addr,
}

/// The server. A disabled one keeps static leases and answers nothing.
pub struct LegacyV6Server {
    config: Option<LegacyV6Config>,
    dns_ips: Vec<Ipv6Addr>,
    leases: Vec<Lease>,
    /// Taken last bytes of the addresses. `reset_leases` does not clear it.
    used: [bool; 256],
    pub(crate) events: Vec<(Notify, Option<Vec<Lease>>)>,
}

impl LegacyV6Server {
    /// Creates an enabled server and loads `leases` into it.
    pub fn new(config: LegacyV6Config, leases: Vec<Lease>) -> Result<Self> {
        if config.server_id.is_empty() {
            return Err(Error::Validation("dhcpv6: empty server id".to_owned()));
        }
        let mut server = Self::disabled();
        server.dns_ips = vec![config.dns_server];
        server.config = Some(config);
        server.reset_leases(leases);

        Ok(server)
    }

    pub fn disabled() -> Self {
        Self {
            config: None,
            dns_ips: Vec::new(),
            leases: Vec::new(),
            used: [false; 256],
            events: Vec::new(),
        }
    }

    /// Sets the identifier and the addresses of the interface.
    pub fn set_identity(&mut self, server_id: Vec<u8>, dns_ips: Vec<Ipv6Addr>) {
        if let Some(config) = self.config.as_mut() {
            config.server_id = server_id;
        }
        self.dns_ips = dns_ips;
    }

    fn lease_seconds(&self) -> u32 {
        match self.config.as_ref().map(|c| c.lease_duration_seconds) {
            Some(0) | None => DEFAULT_LEASE_SECONDS,
            Some(seconds) => seconds,
        }
    }

    fn in_range(&self, ip: IpAddr) -> bool {
        let (Some(config), IpAddr::V6(ip)) = (self.config.as_ref(), ip) else {
            return false;
        };
        let start = config.range_start.octets();
        let ip = ip.octets();

        start[..15] == ip[..15] && start[15] <= ip[15]
    }

    /// `ResetLeases`.
    pub fn reset_leases(&mut self, leases: Vec<Lease>) {
        self.leases.clear();
        for lease in leases {
            if lease.is_static || self.in_range(lease.ip) {
                self.add_lease(lease);
            }
        }
    }

    fn add_lease(&mut self, lease: Lease) {
        self.used[usize::from(last_byte(lease.ip))] = true;
        self.leases.push(lease);
    }

    fn swap_remove(&mut self, index: usize) {
        if index < self.leases.len() {
            let lease = self.leases.swap_remove(index);
            self.used[usize::from(last_byte(lease.ip))] = false;
        }
    }

    pub fn leases(&self, dynamic: bool, statics: bool) -> Vec<Lease> {
        self.leases
            .iter()
            .filter(|l| if l.is_static { statics } else { dynamic })
            .cloned()
            .collect()
    }

    pub(crate) fn stored(&self) -> Vec<Lease> {
        self.leases.clone()
    }

    pub fn mac_by_ip(&self, ip: IpAddr, now: Time) -> Option<Vec<u8>> {
        if !ip.is_ipv6() {
            return None;
        }

        self.leases
            .iter()
            .find(|l| {
                l.ip == ip
                    && l.zone.is_empty()
                    && (l.is_static || (l.expiry.unix, l.expiry.nanos) > (now.unix, now.nanos))
            })
            .map(|l| l.mac.clone())
    }

    fn remove_dynamic(&mut self, mac: &[u8], ip: IpAddr, zone: &str) -> Result<()> {
        let exists = || Error::Validation("static lease already exists".to_owned());
        let mut i = 0;
        while i < self.leases.len() {
            if self.leases[i].mac == mac {
                if self.leases[i].is_static {
                    return Err(exists());
                }
                self.swap_remove(i);
                if i == self.leases.len() {
                    break;
                }
            }
            if self.leases[i].ip == ip && self.leases[i].zone == zone {
                if self.leases[i].is_static {
                    return Err(exists());
                }
                self.swap_remove(i);
            }
            i += 1;
        }

        Ok(())
    }

    fn remove_lease(&mut self, target: &Lease) -> Result<()> {
        let found = self.leases.iter().position(|l| l.same_address(target));
        match found {
            Some(i)
                if self.leases[i].mac == target.mac
                    && self.leases[i].hostname == target.hostname =>
            {
                self.swap_remove(i);
                Ok(())
            }
            _ => Err(Error::Validation("lease not found".to_owned())),
        }
    }

    fn check_static(lease: &Lease) -> Result<()> {
        if !lease.ip.is_ipv6() {
            return Err(Error::Validation("invalid IP".to_owned()));
        }
        agh_base::netutil::validate_mac(&lease.mac)
            .map_err(|e| Error::Validation(format!("validating lease: {e}")))
    }

    /// `AddStaticLease`.
    pub fn add_static_lease(&mut self, mut lease: Lease) -> Result<()> {
        let result = Self::check_static(&lease).and_then(|()| {
            lease.is_static = true;
            self.remove_dynamic(&lease.mac, lease.ip, &lease.zone)
        });
        result.map_err(|e| Error::Validation(format!("dhcpv6: {e}")))?;
        self.add_lease(lease);
        self.events.push((Notify::Store, None));
        self.events.push((Notify::AddedStatic, None));

        Ok(())
    }

    /// `UpdateStaticLease`, which validates nothing.
    pub fn update_static_lease(&mut self, lease: Lease) -> Result<()> {
        let annotate = |e: String| Error::Validation(format!("dhcpv6: updating static lease: {e}"));
        let mac = agh_base::netutil::format_mac(&lease.mac);
        let Some(found) = self.leases.iter().find(|l| l.mac == lease.mac).cloned() else {
            return Err(annotate(format!("can't find lease {mac}")));
        };
        self.remove_lease(&found).map_err(|e| {
            annotate(format!(
                "removing previous lease for {} ({mac}): {e}",
                lease.address()
            ))
        })?;
        self.add_lease(lease);
        self.events.push((Notify::Store, None));
        self.events.push((Notify::RemovedStatic, None));

        Ok(())
    }

    /// `RemoveStaticLease`.
    pub fn remove_static_lease(&mut self, lease: &Lease) -> Result<()> {
        Self::check_static(lease)
            .and_then(|()| self.remove_lease(lease))
            .map_err(|e| Error::Validation(format!("dhcpv6: {e}")))?;
        self.events.push((Notify::Store, None));
        self.events.push((Notify::RemovedStatic, None));

        Ok(())
    }

    fn reserve(&mut self, mac: &[u8], now: Time) -> Option<usize> {
        let start = self.config.as_ref()?.range_start;
        let first = start.octets()[15];
        if let Some(last) = (first..=u8::MAX).find(|last| !self.used[usize::from(*last)]) {
            let mut octets = start.octets();
            octets[15] = last;
            self.add_lease(Lease {
                ip: IpAddr::V6(Ipv6Addr::from(octets)),
                expiry: Time::default(),
                zone: String::new(),
                hostname: String::new(),
                mac: mac.to_vec(),
                is_static: false,
            });

            return Some(self.leases.len() - 1);
        }
        let index = self
            .leases
            .iter()
            .position(|l| !l.is_static && l.expiry.unix <= now.unix)?;
        // `copy` keeps the length of the old address.
        let old = &mut self.leases[index].mac;
        let len = old.len().min(mac.len());
        old[..len].copy_from_slice(&mac[..len]);

        Some(index)
    }

    /// Handles one datagram and returns the reply payload, if any.
    pub fn handle_packet(&mut self, data: &[u8], now: Time) -> Result<Option<Vec<u8>>> {
        let request = parse::message(data)?;
        let Some(config) = self.config.as_ref() else {
            return Ok(None);
        };
        let server_id = config.server_id.clone();
        let Some(client_id) = parse::find(&request.options, CLIENT_ID) else {
            return Ok(None);
        };
        let sent_id = parse::find(&request.options, SERVER_ID);
        let accepted = match request.kind {
            SOLICIT | CONFIRM | REBIND => sent_id.is_none(),
            REQUEST | RENEW | RELEASE | DECLINE => sent_id == Some(server_id.as_slice()),
            _ => true,
        };
        if !accepted {
            return Ok(None);
        }

        let rapid_commit = parse::find(&request.options, RAPID_COMMIT).is_some();
        let response_type = match request.kind {
            SOLICIT if !rapid_commit => ADVERTISE,
            SOLICIT | REQUEST | CONFIRM | RENEW | REBIND | RELEASE | INFORMATION_REQUEST => REPLY,
            _ => return Ok(None),
        };

        let mut response = vec![response_type];
        response.extend_from_slice(&request.xid);
        push_option(&mut response, CLIENT_ID, client_id);
        if request.kind == SOLICIT && rapid_commit {
            push_option(&mut response, RAPID_COMMIT, &[]);
        }
        push_option(&mut response, SERVER_ID, &server_id);

        let mac = request.relay_mac.clone().or_else(|| client_mac(client_id));
        if let Some(mac) = mac {
            self.process(&request, &mac, now, &mut response)?;
        }

        Ok(Some(response))
    }

    /// Adds the lease to the response if the message gets one.
    fn process(
        &mut self,
        request: &parse::Message<'_>,
        mac: &[u8],
        now: Time,
        response: &mut Vec<u8>,
    ) -> Result<()> {
        if !matches!(request.kind, SOLICIT | REQUEST | CONFIRM | RENEW | REBIND) {
            return Ok(());
        }
        let index = match self.leases.iter().position(|l| l.mac == mac) {
            Some(index) => index,
            None if request.kind == SOLICIT => match self.reserve(mac, now) {
                Some(index) => index,
                None => return Ok(()),
            },
            None => return Ok(()),
        };
        let IpAddr::V6(ip) = self.leases[index].ip else {
            return Ok(());
        };

        let ia_na = parse::find(&request.options, IA_NA);
        if request.kind != SOLICIT {
            let Some(ia_na) = ia_na else {
                return Ok(());
            };
            let inner = parse::split(ia_na.get(12..).unwrap_or_default())?;
            let asked = parse::find(&inner, IA_ADDRESS).and_then(|a| a.get(..16));
            if asked != Some(&ip.octets()[..]) {
                return Ok(());
            }
        }

        // `time.Duration` in nanoseconds.
        let mut lifetime = i64::from(self.lease_seconds()) * SECOND;
        match request.kind {
            CONFIRM => lifetime = until(self.leases[index].expiry, now),
            REQUEST | RENEW | REBIND if !self.leases[index].is_static => {
                let seconds = i64::from(self.lease_seconds());
                self.leases[index].expiry = Time {
                    unix: now.unix.saturating_add(seconds),
                    ..now
                };
                self.events.push((Notify::Store, None));
                self.events.push((Notify::Added, None));
            }
            _ => {}
        }

        let mut option = Vec::with_capacity(40);
        option.extend_from_slice(ia_na.and_then(|d| d.get(..4)).unwrap_or(b"ADGH"));
        option.extend_from_slice(&wire_seconds(lifetime / 2));
        option.extend_from_slice(&wire_seconds((lifetime as f32 / 1.5) as i64));
        let mut address = ip.octets().to_vec();
        address.extend_from_slice(&wire_seconds(lifetime));
        address.extend_from_slice(&wire_seconds(lifetime));
        push_option(&mut option, IA_ADDRESS, &address);
        push_option(response, IA_NA, &option);

        // The Go DHCPv6 library merges repeated ORO options before checking
        // whether DNS servers were requested.
        let wants_dns = request
            .options
            .iter()
            .filter(|option| option.0 == ORO)
            .any(|option| {
                option
                    .1
                    .chunks_exact(2)
                    .any(|code| code == DNS_SERVERS.to_be_bytes())
            });
        if wants_dns {
            let servers: Vec<u8> = self.dns_ips.iter().flat_map(|ip| ip.octets()).collect();
            push_option(response, DNS_SERVERS, &servers);
        }
        if let Some(fqdn) = parse::find(&request.options, FQDN) {
            push_option(response, FQDN, fqdn);
        }
        push_option(response, STATUS_CODE, b"\0\0success");

        Ok(())
    }
}

/// The SOLICIT that looks for other servers, as `dhcpv6.NewSolicit` builds it.
pub(crate) fn solicit(mac: &[u8], xid: [u8; 3], duid_time: u32) -> Vec<u8> {
    let mut packet = vec![SOLICIT, xid[0], xid[1], xid[2]];
    let mut duid = vec![0, 1, 0, 1];
    duid.extend_from_slice(&duid_time.to_be_bytes());
    duid.extend_from_slice(mac);
    push_option(&mut packet, CLIENT_ID, &duid);
    push_option(&mut packet, ORO, &[0, 23, 0, 24]);
    // Elapsed time.
    push_option(&mut packet, 8, &[0, 0]);
    let mut ia_na = mac[mac.len().saturating_sub(4)..].to_vec();
    ia_na.resize(12, 0);
    push_option(&mut packet, IA_NA, &ia_na);

    packet
}

/// Whether `data` is an ADVERTISE that answers the SOLICIT of [`solicit`].
pub(crate) fn is_advertise(data: &[u8], solicit: &[u8]) -> bool {
    let (Ok(sent), Ok(got)) = (parse::message(solicit), parse::message(data)) else {
        return false;
    };

    data.first() == Some(&ADVERTISE)
        && got.xid == sent.xid
        && parse::find(&got.options, CLIENT_ID) == parse::find(&sent.options, CLIENT_ID)
}

fn last_byte(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(ip) => ip.octets()[3],
        IpAddr::V6(ip) => ip.octets()[15],
    }
}

fn push_option(out: &mut Vec<u8>, code: u16, data: &[u8]) {
    // The data comes from a datagram, so it fits the length.
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// `ExtractMAC` from a client DUID.
fn client_mac(duid: &[u8]) -> Option<Vec<u8>> {
    let at = match duid.get(..2)? {
        [0, 1] => 8,
        [0, 3] => 4,
        _ => return None,
    };

    duid.get(at..).map(<[u8]>::to_vec)
}

/// `time.Until`, which saturates.
fn until(expiry: Time, now: Time) -> i64 {
    let nanos = |t: Time| i128::from(t.unix) * i128::from(SECOND) + i128::from(t.nanos);

    (nanos(expiry) - nanos(now)).clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// `uint32(d.Round(time.Second) / time.Second)`.
fn wire_seconds(d: i64) -> [u8; 4] {
    let mut r = d % SECOND;
    let rounded = if d < 0 {
        r = -r;
        if r + r < SECOND {
            d + r
        } else {
            d.checked_sub(SECOND - r).unwrap_or(i64::MIN)
        }
    } else if r + r < SECOND {
        d - r
    } else {
        d.checked_add(SECOND - r).unwrap_or(i64::MAX)
    };

    ((rounded / SECOND) as u32).to_be_bytes()
}

#[cfg(test)]
mod tests {
    /// `time.Until` of the zero expiry of a static lease saturates, and the
    /// rounding must not overflow on it.
    #[test]
    fn rounds_the_shortest_duration_like_go() {
        assert_eq!(
            super::wire_seconds(i64::MIN),
            ((i64::MIN / super::SECOND) as u32).to_be_bytes()
        );
    }

    use super::*;

    fn renew(mac: [u8; 6], server_id: &[u8], ip: Ipv6Addr) -> Vec<u8> {
        let mut packet = vec![RENEW, 0, 0, 1];
        let mut client_id = vec![0, 1, 0, 1, 0, 0, 0, 0];
        client_id.extend_from_slice(&mac);
        push_option(&mut packet, CLIENT_ID, &client_id);
        push_option(&mut packet, SERVER_ID, server_id);
        let mut ia_na = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut address = ip.octets().to_vec();
        address.extend_from_slice(&[0; 8]);
        push_option(&mut ia_na, IA_ADDRESS, &address);
        push_option(&mut packet, IA_NA, &ia_na);

        packet
    }

    #[test]
    fn renewal_extends_dynamic_expiry_and_preserves_static_expiry() {
        let now = Time::from_unix_nanos(946_684_800_000_000_000);
        let server_id = vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff];
        let dynamic_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100);
        let static_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 5);
        let config = LegacyV6Config {
            range_start: dynamic_ip,
            lease_duration_seconds: 86_400,
            server_id: server_id.clone(),
            dns_server: Ipv6Addr::LOCALHOST,
        };
        let lease = |ip: Ipv6Addr, n: u8, is_static: bool| Lease {
            ip: IpAddr::V6(ip),
            zone: String::new(),
            expiry: if is_static {
                Time::default()
            } else {
                Time::from_unix_nanos(946_684_799_000_000_000)
            },
            hostname: String::new(),
            mac: vec![2, 0, 0, 0, 0, n],
            is_static,
        };
        let leases = vec![lease(dynamic_ip, 1, false), lease(static_ip, 2, true)];
        let mut server = LegacyV6Server::new(config, leases).ok();
        let server = server.as_mut();
        assert!(server.is_some(), "valid DHCPv6 config");
        let Some(server) = server else { return };

        for (n, ip) in [(1, dynamic_ip), (2, static_ip)] {
            let reply = server.handle_packet(&renew([2, 0, 0, 0, 0, n], &server_id, ip), now);
            assert!(matches!(reply, Ok(Some(_))));
        }

        assert_eq!(
            server.leases[0].expiry,
            Time::from_unix_nanos(946_771_200_000_000_000)
        );
        assert_eq!(server.leases[1].expiry, Time::default());
    }

    #[test]
    fn times_round_like_go_durations() {
        assert_eq!(wire_seconds(-500_000_000), [0xff; 4]);
        assert_eq!(wire_seconds(-250_000_000), [0; 4]);
        assert_eq!(wire_seconds(1_500_000_000), [0, 0, 0, 2]);
    }
}
