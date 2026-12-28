//! `internal/client/storage.go` and `index.go`.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use agh_base::{
    Error,
    hostsfile::DefaultStorage,
    netip::{Addr, Prefix},
    netutil,
    quote::quote,
};

use crate::PersistentClient;
use crate::address_processor::AddressUpdater;
use crate::persistent::{Opaque, format_mac, parse_mac};
use crate::runtime::{RuntimeClient, RuntimeIndex, Source};
use crate::upstream::{ClientUpstreams, CommonUpstreamConfig, UpstreamManager};
use crate::whois::WhoisInfo;

/// The DHCP lease data the storage needs.
pub trait ClientDhcp: Send + Sync {
    /// The address and hostname of every lease.
    fn leases(&self) -> Vec<(Addr, String)>;
    /// The hostname of the client with `ip`.
    fn host_by_ip(&self, ip: &Addr) -> Option<String>;
    /// The hardware address of the client with `ip`.
    fn mac_by_ip(&self, ip: &Addr) -> Option<Vec<u8>>;
}

/// A DHCP server without leases.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmptyDhcp;

impl ClientDhcp for EmptyDhcp {
    fn leases(&self) -> Vec<(Addr, String)> {
        Vec::new()
    }

    fn host_by_ip(&self, _ip: &Addr) -> Option<String> {
        None
    }

    fn mac_by_ip(&self, _ip: &Addr) -> Option<Vec<u8>> {
        None
    }
}

/// `arpdb.Interface`.
pub trait ArpSource: Send + Sync {
    /// Reads the neighbor table again.
    fn refresh(&self) -> Result<(), Error>;
    /// The address and name of every neighbor of the last refresh.
    fn neighbors(&self) -> Vec<(Addr, String)>;
}

/// The filtering settings of one request, as far as clients change them.
pub trait FilterSettings {
    /// Replaces the blocked services.
    fn set_blocked_services(&mut self, services: Option<&Opaque>);
    /// Sets the name and tags of the client.
    fn set_client(&mut self, name: &str, tags: &[String]);
    /// Replaces the filtering switches.
    fn set_own_settings(&mut self, own: OwnSettings<'_>);
}

/// The filtering switches of a client that uses its own settings.
#[derive(Clone, Copy, Debug)]
pub struct OwnSettings<'a> {
    /// Whether filtering is enabled.
    pub filtering_enabled: bool,
    /// Whether safe search is enabled.
    pub safe_search_enabled: bool,
    /// The safe search rewriter of the client.
    pub safe_search: Option<&'a Opaque>,
    /// Whether safe browsing is enabled.
    pub safe_browsing_enabled: bool,
    /// Whether parental control is enabled.
    pub parental_enabled: bool,
}

/// `client.FindParams`: at least one field should be set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FindParams {
    /// A ClientID of a DoH, DoT, or DoQ query.
    pub client_id: Option<String>,
    /// The address of the client.
    pub remote_ip: Option<Addr>,
    /// An exact subnet identifier.
    pub subnet: Option<Prefix>,
    /// A hardware address.
    pub mac: Option<Vec<u8>>,
}

impl FindParams {
    /// `FindParams.Set`: parses a search string.  Text may be both an IP address
    /// and a MAC address.
    pub fn parse(id: &str) -> Result<Self, Error> {
        let mut params = Self {
            remote_ip: netutil::is_valid_ip_string(id)
                .then(|| Addr::try_parse(id))
                .flatten(),
            mac: parse_mac(id),
            ..Self::default()
        };
        if params.remote_ip.is_some() || params.mac.is_some() {
            return Ok(params);
        }

        if netutil::is_valid_ip_prefix_string(id) {
            params.subnet = Some(Prefix::parse(id)?);
        } else if netutil::is_valid_hostname_label(id) {
            params.client_id = Some(id.to_owned());
        } else {
            return Err(Error::msg("bad client identifier"));
        }

        Ok(params)
    }
}

type SubnetKey = (Reverse<i32>, Addr);

fn subnet_key(subnet: Prefix) -> SubnetKey {
    (Reverse(subnet.bits()), subnet.addr())
}

/// The maps hold UIDs.
#[derive(Default)]
struct Index {
    names: BTreeMap<String, String>,
    client_ids: BTreeMap<String, String>,
    ips: BTreeMap<Addr, String>,
    subnets: BTreeMap<SubnetKey, (Prefix, String)>,
    macs: BTreeMap<Vec<u8>, String>,
    clients: BTreeMap<String, PersistentClient>,
}

impl Index {
    fn add(&mut self, c: PersistentClient) {
        let uid = c.uid().to_owned();
        self.names.insert(c.name().to_owned(), uid.clone());
        for id in &c.client_ids {
            self.client_ids.insert(id.clone(), uid.clone());
        }
        for ip in &c.ips {
            self.ips.insert(ip.clone(), uid.clone());
        }
        for &subnet in &c.subnets {
            self.subnets
                .insert(subnet_key(subnet), (subnet, uid.clone()));
        }
        for mac in &c.macs {
            self.macs.insert(mac.clone(), uid.clone());
        }
        self.clients.insert(uid, c);
    }

    fn remove(&mut self, uid: &str) {
        let Some(c) = self.clients.remove(uid) else {
            return;
        };
        self.names.remove(c.name());
        for id in &c.client_ids {
            self.client_ids.remove(id);
        }
        for ip in &c.ips {
            self.ips.remove(ip);
        }
        for &subnet in &c.subnets {
            self.subnets.remove(&subnet_key(subnet));
        }
        for mac in &c.macs {
            self.macs.remove(mac);
        }
    }

    fn check_clashes(&self, c: &PersistentClient) -> Result<(), Error> {
        let other = |uid: Option<&String>| {
            uid.filter(|uid| *uid != c.uid())
                .and_then(|uid| self.clients.get(uid))
        };
        let same = |stored: &PersistentClient, kind: &str, value: String| {
            Err(Error::msg(format!(
                "another client {} uses the same {kind} {}",
                quote(stored.name()),
                quote(value)
            )))
        };

        if let Some(stored) = other(self.names.get(c.name())) {
            return Err(Error::msg(format!(
                "another client uses the same name {}",
                quote(stored.name())
            )));
        }
        for id in &c.client_ids {
            if let Some(stored) = other(self.client_ids.get(id)) {
                return same(stored, "ClientID", id.clone());
            }
        }
        for ip in &c.ips {
            if let Some(stored) = other(self.ips.get(ip)) {
                return same(stored, "IP", ip.to_string());
            }
        }
        for &subnet in &c.subnets {
            let uid = self
                .subnets
                .get(&subnet_key(subnet))
                .filter(|(stored, _)| *stored == subnet)
                .map(|(_, uid)| uid);
            if let Some(stored) = other(uid) {
                return same(stored, "subnet", subnet.to_string());
            }
        }
        for mac in &c.macs {
            if let Some(stored) = other(self.macs.get(mac)) {
                return same(stored, "MAC", format_mac(mac));
            }
        }

        Ok(())
    }

    fn by_uid(&self, uid: Option<&String>) -> Option<&PersistentClient> {
        uid.and_then(|uid| self.clients.get(uid))
    }

    fn find_by_name(&self, name: &str) -> Option<&PersistentClient> {
        self.by_uid(self.names.get(name))
    }

    fn find_by_client_id(&self, id: &str) -> Option<&PersistentClient> {
        self.by_uid(self.client_ids.get(id))
    }

    /// The exact address, then the first subnet in the index order.
    fn find_by_ip(&self, ip: &Addr) -> Option<&PersistentClient> {
        let uid = self.ips.get(ip).or_else(|| {
            let unzoned = ip.without_zone();
            self.subnets
                .values()
                .find(|(subnet, _)| subnet.contains(unzoned.clone()))
                .map(|(_, uid)| uid)
        });

        self.by_uid(uid)
    }

    fn find_by_subnet(&self, subnet: Prefix) -> Option<&PersistentClient> {
        let uid = self
            .subnets
            .get(&subnet_key(subnet))
            .filter(|(stored, _)| *stored == subnet)
            .map(|(_, uid)| uid);

        self.by_uid(uid)
    }

    fn find_by_mac(&self, mac: &[u8]) -> Option<&PersistentClient> {
        self.by_uid(self.macs.get(mac))
    }

    fn find_by_id(&self, id: &str) -> Option<&PersistentClient> {
        self.find_by_client_id(id)
            .or_else(|| Addr::try_parse(id).and_then(|ip| self.find_by_ip(&ip)))
            .or_else(|| parse_mac(id).and_then(|mac| self.find_by_mac(&mac)))
    }

    fn find_by_ip_without_zone(&self, ip: &Addr) -> Option<&PersistentClient> {
        if !ip.is_valid() {
            return None;
        }

        let uid = self
            .ips
            .iter()
            .find(|(stored, _)| stored.without_zone() == *ip)
            .map(|(_, uid)| uid);

        self.by_uid(uid)
    }
}

struct State {
    index: Index,
    runtime: RuntimeIndex,
    upstreams: UpstreamManager,
}

struct Shared {
    state: Mutex<State>,
    dhcp: Arc<dyn ClientDhcp>,
    /// `None` after a failed refresh.  The lock also serializes reloads.
    arp: Mutex<Option<Arc<dyn ArpSource>>>,
    factory: Arc<dyn ClientUpstreams>,
    runtime_source_dhcp: bool,
    stopped: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn reload_arp(&self) {
        let mut arp = lock(&self.arp);
        let Some(source) = arp.as_ref() else {
            return;
        };
        if source.refresh().is_err() {
            *arp = None;

            return;
        }

        let neighbors = source.neighbors();
        if neighbors.is_empty() {
            return;
        }

        let mut state = lock(&self.state);
        state.runtime.clear_source(Source::Arp);
        for (ip, name) in neighbors {
            state.runtime.set_info(ip, Source::Arp, vec![name]);
        }
        state.runtime.remove_empty();
    }

    fn add_from_hosts(&self, hosts: &DefaultStorage) {
        let mut state = lock(&self.state);
        state.runtime.clear_source(Source::HostsFile);
        hosts.range_names(|ip, names| {
            // The first name of the first record is the canonical one.
            if let Some(name) = names.first() {
                state
                    .runtime
                    .set_info(ip, Source::HostsFile, vec![name.clone()]);
            }

            true
        });
        state.runtime.remove_empty();
    }

    /// The index lookup with the DHCP lease fallback.
    fn find_by_ip<'a>(&self, index: &'a Index, ip: &Addr) -> Option<&'a PersistentClient> {
        index.find_by_ip(ip).or_else(|| {
            self.dhcp
                .mac_by_ip(ip)
                .and_then(|mac| index.find_by_mac(&mac))
        })
    }
}

/// `client.StorageConfig`.
pub struct StorageConfig {
    /// DHCP lease data.
    pub dhcp: Arc<dyn ClientDhcp>,
    /// The system neighbor table.
    pub arp: Option<Arc<dyn ArpSource>>,
    /// Updates of the system hosts files.
    pub hosts: Option<mpsc::Receiver<Arc<DefaultStorage>>>,
    /// The upstream parser.
    pub upstreams: Arc<dyn ClientUpstreams>,
    /// Persistent clients of the configuration file.
    pub initial_clients: Vec<PersistentClient>,
    /// The period of the ARP reload; zero disables it.
    pub arp_clients_update_period: Duration,
    /// Whether DHCP leases are a source of runtime clients.
    pub runtime_source_dhcp: bool,
}

impl StorageConfig {
    /// A configuration without any source of runtime clients.
    pub fn new(upstreams: Arc<dyn ClientUpstreams>) -> Self {
        Self {
            dhcp: Arc::new(EmptyDhcp),
            arp: None,
            hosts: None,
            upstreams,
            initial_clients: Vec::new(),
            arp_clients_update_period: Duration::ZERO,
            runtime_source_dhcp: false,
        }
    }
}

/// How often the hosts thread looks for a shutdown.
const STOP_POLL: Duration = Duration::from_millis(100);

/// `client.Storage`: persistent and runtime clients.  All methods may be called
/// from any thread.
pub struct Storage {
    shared: Arc<Shared>,
    hosts: Mutex<Option<mpsc::Receiver<Arc<DefaultStorage>>>>,
    arp_period: Duration,
    /// Dropping it stops the ARP thread.
    done: Mutex<Option<mpsc::Sender<()>>>,
}

impl Storage {
    /// `NewStorage`: adds the initial clients and reads the neighbor table.
    pub fn new(config: StorageConfig) -> Result<Self, Error> {
        let storage = Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    index: Index::default(),
                    runtime: RuntimeIndex::default(),
                    upstreams: UpstreamManager::default(),
                }),
                dhcp: config.dhcp,
                arp: Mutex::new(config.arp),
                factory: config.upstreams,
                runtime_source_dhcp: config.runtime_source_dhcp,
                stopped: AtomicBool::new(false),
            }),
            hosts: Mutex::new(config.hosts),
            arp_period: config.arp_clients_update_period,
            done: Mutex::new(None),
        };

        for (i, client) in config.initial_clients.into_iter().enumerate() {
            let name = quote(client.name());
            storage
                .add(client)
                .map_err(|err| err.context(format!("adding client {name} at index {i}")))?;
        }
        storage.reload_arp();

        Ok(storage)
    }

    /// Starts the threads that update the runtime clients.
    pub fn start(&self) {
        let (done, stopped) = mpsc::channel::<()>();
        *lock(&self.done) = Some(done);

        let period = self.arp_period;
        if !period.is_zero() {
            let shared = Arc::clone(&self.shared);
            drop(thread::spawn(move || {
                while stopped.recv_timeout(period) == Err(mpsc::RecvTimeoutError::Timeout) {
                    shared.reload_arp();
                }
            }));
        }

        if let Some(hosts) = lock(&self.hosts).take() {
            let shared = Arc::clone(&self.shared);
            drop(thread::spawn(move || {
                while !shared.stopped.load(Ordering::Acquire) {
                    match hosts.recv_timeout(STOP_POLL) {
                        Ok(update) => shared.add_from_hosts(&update),
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            }));
        }
    }

    /// Stops the threads and drops the custom upstreams.
    pub fn shutdown(&self) {
        self.shared.stopped.store(true, Ordering::Release);
        lock(&self.done).take();
        lock(&self.shared.state).upstreams.close();
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.shared.state)
    }

    fn validate(&self, client: &mut PersistentClient, require_uid: bool) -> Result<(), Error> {
        client.validate_identity(require_uid)?;
        self.shared
            .factory
            .validate(&client.upstreams)
            .map_err(|err| err.context("invalid upstream servers"))?;
        client.validate_tags()
    }

    /// Adds a client if its name, UID, and identifiers do not conflict.
    pub fn add(&self, mut client: PersistentClient) -> Result<(), Error> {
        let mut add = || {
            self.validate(&mut client, true)?;

            let mut state = self.state();
            if let Some(stored) = state.index.clients.get(client.uid()) {
                return Err(Error::msg(format!(
                    "another client {} uses the same uid",
                    quote(stored.name())
                )));
            }
            state.index.check_clashes(&client)?;
            state.upstreams.update_client(&client);
            state.index.add(std::mem::take(&mut client));

            Ok(())
        };

        add().map_err(|err: Error| err.context("adding client"))
    }

    /// Updates a stored client by its current name and keeps its UID.
    pub fn update(&self, name: &str, mut client: PersistentClient) -> Result<(), Error> {
        let mut update = || {
            self.validate(&mut client, false)?;

            let mut state = self.state();
            let Some(stored) = state.index.find_by_name(name) else {
                return Err(Error::msg(format!("client {} is not found", quote(name))));
            };
            let uid = stored.uid().to_owned();
            client.set_uid(&uid);
            state.index.check_clashes(&client)?;
            state.index.remove(&uid);
            state.upstreams.update_client(&client);
            state.index.add(std::mem::take(&mut client));

            Ok(())
        };

        update().map_err(|err: Error| err.context("updating client"))
    }

    /// Removes a persistent client by name.
    pub fn remove_by_name(&self, name: &str) -> bool {
        let mut state = self.state();
        let Some(uid) = state.index.names.get(name).cloned() else {
            return false;
        };
        state.index.remove(&uid);
        state.upstreams.remove(&uid);

        true
    }

    /// `Storage.Find`: the ClientID, address, subnet, and MAC in turn.
    pub fn find(&self, params: &FindParams) -> Option<PersistentClient> {
        let state = self.state();
        let index = &state.index;

        params
            .client_id
            .as_deref()
            .and_then(|id| index.find_by_client_id(id))
            .or_else(|| {
                params
                    .remote_ip
                    .as_ref()
                    .and_then(|ip| self.shared.find_by_ip(index, ip))
            })
            .or_else(|| params.subnet.and_then(|s| index.find_by_subnet(s)))
            .or_else(|| params.mac.as_deref().and_then(|m| index.find_by_mac(m)))
            .cloned()
    }

    /// `Storage.FindLoose`: also ignores the zones of stored addresses.
    pub fn find_loose(&self, ip: &Addr, id: &str) -> Option<PersistentClient> {
        let state = self.state();
        let index = &state.index;

        index
            .find_by_id(id)
            // A lease ends the search, even if no client has its address.
            .or_else(|| match self.shared.dhcp.mac_by_ip(ip) {
                Some(mac) => index.find_by_mac(&mac),
                None => index.find_by_ip_without_zone(ip),
            })
            .cloned()
    }

    /// Calls `f` for the persistent clients in name order until it returns
    /// false.  `f` must not call the storage.
    pub fn range_by_name(&self, mut f: impl FnMut(&PersistentClient) -> bool) {
        let state = self.state();
        for uid in state.index.names.values() {
            if let Some(client) = state.index.clients.get(uid)
                && !f(client)
            {
                break;
            }
        }
    }

    /// The number of persistent clients.
    pub fn size(&self) -> usize {
        self.state().index.clients.len()
    }

    /// Reads the neighbor table into the runtime clients.
    pub fn reload_arp(&self) {
        self.shared.reload_arp();
    }

    /// Replaces the hosts file information of the runtime clients.
    pub fn add_from_hosts(&self, hosts: &DefaultStorage) {
        self.shared.add_from_hosts(hosts);
    }

    /// Reads the DHCP leases into the runtime clients, if they are a source.
    pub fn update_dhcp(&self) {
        self.update_dhcp_with(|| self.shared.dhcp.leases());
    }

    fn update_dhcp_with(&self, leases: impl FnOnce() -> Vec<(Addr, String)>) {
        if !self.shared.runtime_source_dhcp {
            return;
        }

        let mut state = self.state();
        // Go serializes reading the snapshot with replacing runtime DHCP data.
        let leases = leases();
        state.runtime.clear_source(Source::Dhcp);
        for (ip, host) in leases {
            state.runtime.set_info(ip, Source::Dhcp, vec![host]);
        }
        state.runtime.remove_empty();
    }

    /// Returns the runtime client of `ip`, adding its DHCP hostname first.
    pub fn client_runtime(&self, ip: &Addr) -> Option<RuntimeClient> {
        let mut state = self.state();
        let stored = state.runtime.client(ip);
        // The hosts file has a higher priority than DHCP.
        if !self.shared.runtime_source_dhcp || stored.is_some_and(RuntimeClient::has_hosts_file) {
            return stored.cloned();
        }

        match self.shared.dhcp.host_by_ip(ip) {
            Some(host) if !host.is_empty() => Some(
                state
                    .runtime
                    .set_info(ip.clone(), Source::Dhcp, vec![host])
                    .clone(),
            ),
            _ => stored.cloned(),
        }
    }

    /// Calls `f` for the runtime clients until it returns false.  `f` must not
    /// call the storage.
    pub fn range_runtime(&self, mut f: impl FnMut(&RuntimeClient) -> bool) {
        for client in self.state().runtime.clients() {
            if !f(client) {
                break;
            }
        }
    }

    /// `AllowedTags`.
    pub fn allowed_tags(&self) -> &'static [&'static str] {
        &crate::ALLOWED_TAGS
    }

    /// The custom upstreams of the client with the ClientID or address.
    pub fn custom_upstream_config(&self, client_id: &str, ip: &Addr) -> Option<Opaque> {
        let mut state = self.state();
        let State {
            index, upstreams, ..
        } = &mut *state;
        let client = index
            .find_by_client_id(client_id)
            .or_else(|| self.shared.find_by_ip(index, ip))?;

        upstreams.config(&*self.shared.factory, client.uid(), client.name())
    }

    /// Sets the settings shared by all custom upstreams.
    pub fn update_common_upstream_config(&self, config: CommonUpstreamConfig) {
        self.state().upstreams.update_common(config);
    }

    /// Clears the caches of the custom upstreams.
    pub fn clear_upstream_cache(&self) {
        self.state().upstreams.clear_cache(&*self.shared.factory);
    }

    /// Applies the settings of the client with the ClientID or address.
    pub fn apply_client_filtering<S: FilterSettings + ?Sized>(
        &self,
        client_id: &str,
        ip: &Addr,
        settings: &mut S,
    ) {
        let state = self.state();
        let Some(client) = state
            .index
            .find_by_client_id(client_id)
            .or_else(|| self.shared.find_by_ip(&state.index, ip))
        else {
            return;
        };

        if client.use_own_blocked_services {
            settings.set_blocked_services(client.blocked_services.as_ref());
        }
        settings.set_client(client.name(), &client.tags);
        if client.use_own_settings {
            settings.set_own_settings(OwnSettings {
                filtering_enabled: client.filtering_enabled,
                safe_search_enabled: client.safe_search_enabled,
                safe_search: client.safe_search.as_ref(),
                safe_browsing_enabled: client.safe_browsing_enabled,
                parental_enabled: client.parental_enabled,
            });
        }
    }
}

impl Drop for Storage {
    fn drop(&mut self) {
        self.shared.stopped.store(true, Ordering::Release);
    }
}

impl AddressUpdater for Storage {
    fn update_address(&self, ip: &Addr, host: &str, info: Option<&WhoisInfo>) {
        if host.is_empty() && info.is_none() {
            return;
        }

        let mut state = self.state();
        if !host.is_empty() {
            state
                .runtime
                .set_info(ip.clone(), Source::Rdns, vec![host.to_owned()]);
        }
        let Some(info) = info else {
            return;
        };
        // WHOIS data is not kept for persistent clients; a DHCP MAC match does
        // not count.
        if state.index.find_by_ip(ip).is_some() {
            return;
        }

        state.runtime.set_whois(ip.clone(), info.clone());
    }
}

#[cfg(test)]
mod tests {
    use std::{
        panic::{AssertUnwindSafe, catch_unwind},
        sync::TryLockError,
    };

    use super::*;

    struct TestUpstreams;

    impl ClientUpstreams for TestUpstreams {
        fn validate(&self, _upstreams: &[String]) -> Result<(), Error> {
            Ok(())
        }

        fn build(
            &self,
            _upstreams: &[String],
            _common: &CommonUpstreamConfig,
            _cache_enabled: bool,
            _cache_size: u32,
            _client_name: &str,
        ) -> Option<Opaque> {
            None
        }

        fn clear_cache(&self, _config: &Opaque) {}
    }

    struct PanickingDhcp;

    impl ClientDhcp for PanickingDhcp {
        fn leases(&self) -> Vec<(Addr, String)> {
            panic!("DHCP lease provider panicked")
        }

        fn host_by_ip(&self, _ip: &Addr) -> Option<String> {
            None
        }

        fn mac_by_ip(&self, _ip: &Addr) -> Option<Vec<u8>> {
            None
        }
    }

    #[test]
    fn update_dhcp_holds_state_lock_while_reading_leases() {
        let mut config = StorageConfig::new(Arc::new(TestUpstreams));
        config.runtime_source_dhcp = true;
        let Ok(storage) = Storage::new(config) else {
            panic!("creating storage failed");
        };

        let mut observed_locked_state = false;
        storage.update_dhcp_with(|| {
            observed_locked_state = matches!(
                storage.shared.state.try_lock(),
                Err(TryLockError::WouldBlock)
            );
            Vec::new()
        });

        assert!(
            observed_locked_state,
            "DHCP leases were read outside the state lock"
        );
    }

    #[test]
    fn update_dhcp_clears_stale_source_before_panicking_lease_provider() {
        let mut config = StorageConfig::new(Arc::new(TestUpstreams));
        config.dhcp = Arc::new(PanickingDhcp);
        config.runtime_source_dhcp = true;
        let Ok(storage) = Storage::new(config) else {
            panic!("creating storage failed");
        };
        let stale_ip = Addr::parse("192.0.2.10").unwrap();
        let shared_ip = Addr::parse("192.0.2.11").unwrap();
        {
            let mut state = storage.state();
            state.runtime.set_info(
                stale_ip.clone(),
                Source::Dhcp,
                vec!["stale.example".to_owned()],
            );
            state.runtime.set_info(
                shared_ip.clone(),
                Source::Dhcp,
                vec!["stale.example".to_owned()],
            );
            state.runtime.set_info(
                shared_ip.clone(),
                Source::Arp,
                vec!["arp.example".to_owned()],
            );
        }

        let panic = catch_unwind(AssertUnwindSafe(|| {
            storage.update_dhcp();
        }));
        assert!(panic.is_err(), "lease-provider panic should propagate");

        let stale = storage
            .client_runtime(&stale_ip)
            .expect("runtime entry remains until remove_empty runs");
        assert_eq!(stale.info(), (Source::None, ""));
        let shared = storage
            .client_runtime(&shared_ip)
            .expect("runtime entry with ARP data remains");
        assert_eq!(shared.info(), (Source::Arp, "arp.example"));
    }
}
