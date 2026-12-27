//! The DHCP service of `internal/dhcpd`: both servers, the lease database and
//! the listeners.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;

use agh_base::netip::Addr;
use parking_lot::Mutex;

use crate::config::{V4ServerConf, validate_legacy_v4};
use crate::database::LeaseDb;
use crate::host::{Host, RaParams, Running};
use crate::{
    Destination, Error, Lease, LegacyV4Config, LegacyV4Server, LegacyV6Config, LegacyV6Server,
    Notify, Result,
};

const DAY: u32 = 86_400;
const DB_FILE: &str = "leases.json";

/// `V4ServerConf` as configured.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct V4Settings {
    pub gateway_ip: Addr,
    pub subnet_mask: Addr,
    pub range_start: Addr,
    pub range_end: Addr,
    pub lease_duration: u32,
    /// The ICMP probe timeout in milliseconds; zero turns the probe off.
    pub icmp_timeout: u32,
    pub options: Vec<String>,
}

/// `V6ServerConf` as configured.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct V6Settings {
    pub range_start: Addr,
    pub lease_duration: u32,
    pub ra_slaac_only: bool,
    pub ra_allow_slaac: bool,
}

/// The DHCP section of the configuration.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DhcpSettings {
    pub enabled: bool,
    pub interface_name: String,
    pub local_domain_name: String,
    pub data_dir: PathBuf,
    pub v4: V4Settings,
    pub v6: V6Settings,
}

pub(crate) struct V4 {
    /// `None` when the configuration did not validate.
    pub settings: Option<V4Settings>,
    pub enabled: bool,
    pub server: LegacyV4Server,
    running: Option<Box<dyn Running>>,
}

pub(crate) struct V6 {
    pub settings: V6Settings,
    pub enabled: bool,
    pub server: LegacyV6Server,
    running: Option<Box<dyn Running>>,
    ra: Option<Box<dyn Running>>,
}

pub(crate) struct State {
    pub enabled: bool,
    pub interface_name: String,
    pub local_domain_name: String,
    /// `s.conf.Conf4` and `s.conf.Conf6`, which `set_config` reads.
    pub conf4: V4Settings,
    pub conf6: V6Settings,
    pub v4: V4,
    pub v6: V6,
}

type Listener = Arc<dyn Fn(Notify) + Send + Sync>;
type ConfigModified = Arc<dyn Fn() + Send + Sync>;

/// The DHCP service.
pub struct Dhcp {
    pub(crate) host: Arc<dyn Host>,
    pub(crate) state: Mutex<State>,
    listeners: Mutex<Vec<Listener>>,
    modified: Mutex<Option<ConfigModified>>,
    db_path: PathBuf,
}

/// `newV4Server`: an unconfigured server and the error if `settings` do not
/// validate.
pub(crate) fn new_v4(mut settings: V4Settings, enabled: bool) -> (V4, Option<Error>) {
    let conf = V4ServerConf {
        gateway_ip: settings.gateway_ip.to_std(),
        subnet_mask: settings.subnet_mask.to_std(),
        range_start: settings.range_start.to_std(),
        range_end: settings.range_end.to_std(),
    };
    let ipv4 = |a: &Addr| a.unmap().as_4().map(Ipv4Addr::from);
    let built = validate_legacy_v4(Some(&conf)).and_then(|()| {
        let (Some(gateway_ip), Some(subnet_mask), Some(range_start), Some(range_end)) = (
            ipv4(&settings.gateway_ip),
            ipv4(&settings.subnet_mask),
            ipv4(&settings.range_start),
            ipv4(&settings.range_end),
        ) else {
            return Err(Error::Validation("dhcpv4: nil config".to_owned()));
        };
        LegacyV4Server::new(
            LegacyV4Config {
                gateway_ip,
                subnet_mask,
                range_start,
                range_end,
                server_ip: Ipv4Addr::UNSPECIFIED,
                lease_duration_seconds: settings.lease_duration,
                options: settings.options.clone(),
            },
            Vec::new(),
        )
    });
    let (settings, server, error) = match built {
        Ok(server) => {
            if settings.lease_duration == 0 {
                settings.lease_duration = DAY;
            }
            (Some(settings), server, None)
        }
        Err(err) => (None, LegacyV4Server::unconfigured(), Some(err)),
    };
    let enabled = enabled && settings.is_some();

    (
        V4 {
            settings,
            enabled,
            server,
            running: None,
        },
        error,
    )
}

/// `newV6Server`.
pub(crate) fn new_v6(mut settings: V6Settings, enabled: bool) -> (V6, Option<Error>) {
    let mut server = LegacyV6Server::disabled();
    let mut error = None;
    if enabled {
        let start = settings.range_start.clone();
        match start.to_std() {
            Some(IpAddr::V6(range_start)) if !start.is_4_in_6() => {
                if settings.lease_duration == 0 {
                    settings.lease_duration = DAY;
                }
                // The identifier and the DNS address come with the interface.
                let config = LegacyV6Config {
                    range_start,
                    lease_duration_seconds: settings.lease_duration,
                    server_id: vec![0, 3, 0, 1],
                    dns_server: Ipv6Addr::UNSPECIFIED,
                };
                match LegacyV6Server::new(config, Vec::new()) {
                    Ok(created) => server = created,
                    Err(err) => error = Some(err),
                }
            }
            _ if !start.is_valid() => {
                error = Some(Error::Validation(format!(
                    "dhcpv6: invalid range-start ip: {start}"
                )));
            }
            _ => {
                error = Some(Error::Validation(
                    "dhcpv6: range-start is not an ipv6 address".to_owned(),
                ));
            }
        }
    }

    (
        V6 {
            settings,
            enabled,
            server,
            running: None,
            ra: None,
        },
        error,
    )
}

/// `aghnet.IsIPv6`.
pub(crate) fn is_ipv6(addr: &Addr) -> bool {
    addr.is_6() && !addr.is_4_in_6()
}

impl Dhcp {
    /// `Create`: builds both servers and loads the lease database.
    pub fn new(settings: DhcpSettings, host: Arc<dyn Host>) -> Result<Arc<Self>> {
        let v4_enabled = settings.enabled && settings.v4.range_start.is_valid();
        let (v4, error) = new_v4(settings.v4.clone(), v4_enabled);
        if let Some(err) = error
            && v4_enabled
        {
            return Err(Error::Validation(format!("creating dhcpv4 srv: {err}")));
        }
        let v6_enabled = settings.enabled && is_ipv6(&settings.v6.range_start);
        let (v6, error) = new_v6(settings.v6.clone(), v6_enabled);
        if let Some(err) = error {
            return Err(Error::Validation(format!("creating dhcpv6 srv: {err}")));
        }
        let dhcp = Arc::new(Self {
            host,
            db_path: settings.data_dir.join(DB_FILE),
            state: Mutex::new(State {
                enabled: settings.enabled,
                interface_name: settings.interface_name,
                local_domain_name: settings.local_domain_name,
                conf4: settings.v4,
                conf6: settings.v6,
                v4,
                v6,
            }),
            listeners: Mutex::new(Vec::new()),
            modified: Mutex::new(None),
        });
        dhcp.load_db(&mut dhcp.state.lock())
            .map_err(|e| Error::Validation(format!("loading db: {e}")))?;

        Ok(dhcp)
    }

    /// Registers a listener for lease changes.
    pub fn on_change(&self, listener: impl Fn(Notify) + Send + Sync + 'static) {
        self.listeners.lock().push(Arc::new(listener));
    }

    /// Sets what runs after the configuration changed through the API.
    pub fn on_config_modified(&self, modified: impl Fn() + Send + Sync + 'static) {
        *self.modified.lock() = Some(Arc::new(modified));
    }

    pub(crate) fn config_modified(&self) {
        let modified = self.modified.lock().clone();
        if let Some(modified) = modified {
            modified();
        }
    }

    pub fn enabled(&self) -> bool {
        self.state.lock().enabled
    }

    /// `WriteDiskConfig`: what is saved to the configuration file.
    pub fn settings(&self) -> DhcpSettings {
        let state = self.state.lock();

        DhcpSettings {
            enabled: state.enabled,
            interface_name: state.interface_name.clone(),
            local_domain_name: state.local_domain_name.clone(),
            data_dir: self.db_path.parent().map(PathBuf::from).unwrap_or_default(),
            v4: state.v4.settings.clone().unwrap_or_default(),
            v6: state.v6.settings.clone(),
        }
    }

    pub(crate) fn load_db(&self, state: &mut State) -> Result<()> {
        let leases = LeaseDb::load(&self.db_path)?;
        let (v4, v6) = leases.into_iter().partition(|l| l.ip.is_ipv4());
        state.v4.server.reset_leases(v4, self.host.now());
        state.v6.server.reset_leases(v6);

        Ok(())
    }

    fn store_db(&self, state: &State, v4: Option<Vec<Lease>>) -> Result<()> {
        let mut leases = v4.unwrap_or_else(|| state.v4.server.stored());
        leases.extend(state.v6.server.stored());
        LeaseDb::store(&self.db_path, &leases)
    }

    /// `resetLeases`.
    pub(crate) fn reset_leases_locked(&self, state: &mut State) -> Result<()> {
        state.v4.server.reset_leases(Vec::new(), self.host.now());
        state.v6.server.reset_leases(Vec::new());

        self.store_db(state, None)
    }

    pub(crate) fn db_path(&self) -> &PathBuf {
        &self.db_path
    }

    /// Persists what the servers asked for and returns what listeners get.
    pub(crate) fn drain(&self, state: &mut State) -> Vec<Notify> {
        let mut events = std::mem::take(&mut state.v4.server.events);
        events.append(&mut state.v6.server.events);
        let mut notify = Vec::new();
        for (what, snapshot) in events {
            if what != Notify::Store {
                notify.push(what);
            } else if let Err(err) = self.store_db(state, snapshot) {
                self.host.log_error(&format!("updating db: {err}"));
            }
        }

        notify
    }

    pub(crate) fn publish(&self, events: Vec<Notify>) {
        let listeners = self.listeners.lock().clone();
        for what in events {
            for listener in &listeners {
                listener(what);
            }
        }
    }

    /// Runs `change` on the state, then persists and publishes its events.
    pub(crate) fn update<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        let (result, events) = {
            let mut state = self.state.lock();
            let result = change(&mut state);
            let events = self.drain(&mut state);
            (result, events)
        };
        self.publish(events);

        result
    }

    /// `Leases`: the DHCPv4 leases and then the DHCPv6 ones.
    pub fn leases(&self) -> Vec<Lease> {
        self.leases_locked(&self.state.lock())
    }

    pub(crate) fn leases_locked(&self, state: &State) -> Vec<Lease> {
        let mut leases = state.v4.server.leases(self.host.now(), true, true);
        leases.extend(state.v6.server.leases(true, true));

        leases
    }

    pub fn mac_by_ip(&self, ip: IpAddr) -> Option<Vec<u8>> {
        let now = self.host.now();
        let state = self.state.lock();
        if ip.is_ipv4() {
            state.v4.server.mac_by_ip(ip, now)
        } else {
            state.v6.server.mac_by_ip(ip, now)
        }
    }

    /// `HostByIP`, which only knows DHCPv4.
    pub fn host_by_ip(&self, ip: IpAddr) -> String {
        if !ip.is_ipv4() {
            return String::new();
        }

        self.state.lock().v4.server.host_by_ip(ip, self.host.now())
    }

    /// `IPByHost`, which only knows DHCPv4.
    pub fn ip_by_host(&self, host: &str) -> Option<IpAddr> {
        self.state
            .lock()
            .v4
            .server
            .ip_by_host(host, self.host.now())
    }

    /// Handles a DHCPv4 datagram from `peer`.
    pub fn handle_v4(&self, data: &[u8], peer: SocketAddrV4) -> Option<(Destination, Vec<u8>)> {
        let now = self.host.now();
        self.update(|state| state.v4.server.handle(data, peer, now))
            .unwrap_or_else(|err| {
                self.host.log_error(&err.to_string());
                None
            })
    }

    /// Handles a DHCPv6 datagram.
    pub fn handle_v6(&self, data: &[u8]) -> Option<Vec<u8>> {
        let now = self.host.now();
        self.update(|state| state.v6.server.handle_packet(data, now))
            .unwrap_or_else(|err| {
                self.host.log_error(&err.to_string());
                None
            })
    }

    /// Starts the listeners of the enabled servers.
    pub fn start(self: &Arc<Self>) -> Result<()> {
        self.start_v4()?;
        self.start_v6()
    }

    fn interface(&self, name: &str) -> std::result::Result<crate::Iface, String> {
        self.host
            .interface(name)
            .map_err(|e| format!("finding interface {name} by name: {e}"))
    }

    fn start_v4(self: &Arc<Self>) -> Result<()> {
        let annotate = |e: String| Error::Validation(format!("dhcpv4: {e}"));
        let (name, icmp_timeout) = {
            let state = self.state.lock();
            let Some(settings) = state.v4.settings.as_ref().filter(|_| state.v4.enabled) else {
                return Ok(());
            };
            (state.interface_name.clone(), settings.icmp_timeout)
        };
        let iface = self.interface(&name).map_err(annotate)?;
        if iface.v4.is_empty() {
            // Addresses may appear later; Go gives up here.
            return Ok(());
        }
        let mut dns = iface.v4.clone();
        if dns.len() == 1 {
            dns.push(dns[0]);
        }
        let broadcast = {
            let mut state = self.state.lock();
            state.v4.server.set_dns_ips(dns);
            if icmp_timeout != 0 {
                let probe = self.host.probe(icmp_timeout);
                state.v4.server.set_probe(probe);
            }
            let Some(config) = state.v4.server.config() else {
                return Ok(());
            };
            let mask = u32::from(config.subnet_mask);
            let mask = if mask.leading_ones() == mask.count_ones() {
                mask
            } else {
                0
            };
            Ipv4Addr::from(u32::from(config.gateway_ip) | !mask)
        };
        let running = self
            .host
            .listen_v4(self.clone(), &iface, iface.v4[0], broadcast)
            .map_err(annotate)?;
        self.state.lock().v4.running = Some(running);
        self.publish(vec![Notify::Added]);

        Ok(())
    }

    fn start_v6(self: &Arc<Self>) -> Result<()> {
        let annotate = |e: String| Error::Validation(format!("dhcpv6: {e}"));
        let (name, settings) = {
            let state = self.state.lock();
            if !state.v6.enabled {
                return Ok(());
            }
            (state.interface_name.clone(), state.v6.settings.clone())
        };
        let iface = self.interface(&name).map_err(annotate)?;
        let Some(first) = iface.v6.first().copied() else {
            return Ok(());
        };
        let mut dns = iface.v6.clone();
        if dns.len() == 1 {
            dns.push(first);
        }
        let source = dns
            .iter()
            .copied()
            .find(Ipv6Addr::is_unicast_link_local)
            .unwrap_or(first);
        let ra = if settings.ra_allow_slaac || settings.ra_slaac_only {
            agh_base::netutil::validate_mac(&iface.mac)
                .map_err(|e| annotate(format!("creating packet: {e}")))?;
            let Some(IpAddr::V6(prefix)) = settings.range_start.to_std() else {
                return Ok(());
            };
            let params = RaParams {
                slaac_only: settings.ra_slaac_only,
                source,
                dns: source,
                prefix,
            };
            Some(self.host.advertise(&iface, params).map_err(annotate)?)
        } else {
            None
        };
        self.state.lock().v6.ra = ra;
        if settings.ra_slaac_only {
            return Ok(());
        }
        agh_base::netutil::validate_mac(&iface.mac)
            .map_err(|e| annotate(format!("validating interface {}: {e}", iface.name)))?;

        // A DUID-LLT with the time of the start, in seconds since 2000.
        let time = (self.host.now().unix - 946_684_800) as u32;
        let mut duid = vec![0, 1, 0, 1];
        duid.extend_from_slice(&time.to_be_bytes());
        duid.extend_from_slice(&iface.mac);
        self.state.lock().v6.server.set_identity(duid, dns);

        let running = self
            .host
            .listen_v6(self.clone(), &iface)
            .map_err(annotate)?;
        self.state.lock().v6.running = Some(running);

        Ok(())
    }

    /// Stops the listeners.
    pub fn stop(&self) {
        // Listener threads may be waiting for the lock, so drop them outside.
        let (v4, v6, ra) = {
            let mut state = self.state.lock();
            (
                state.v4.running.take(),
                state.v6.running.take(),
                state.v6.ra.take(),
            )
        };
        let had_v4 = v4.is_some();
        drop((v4, ra, v6));
        if had_v4 {
            self.publish(vec![Notify::RemovedAll]);
        }
    }
}
