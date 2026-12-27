//! Runs the operations of `rust/oracle/client` against the public crate API and
//! returns each result in the form the Go oracle writes.

#![allow(dead_code, clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use agh_base::hostsfile::{DefaultStorage, Record};
use agh_base::netip::Addr;
use agh_base::netutil::is_locally_served;
use agh_client::address_processor::{
    AddressProcessor, AddressUpdater, Config, DefaultAddrProc, EmptyAddrProc,
};
use agh_client::rdns::{DEFAULT_CACHE_SIZE, DEFAULT_CACHE_TTL, Exchanger, Rdns};
use agh_client::runtime::RuntimeClient;
use agh_client::whois::{Resolver, ResolverConfig, WhoisDialer, WhoisInfo};
use agh_client::{
    ArpSource, ClientDhcp, ClientUpstreams, CommonUpstreamConfig, FilterSettings, FindParams,
    OwnSettings, PersistentClient, Storage, StorageConfig,
};
use agh_dnsproxy::{CustomUpstreamConfig, Routes};
use serde_json::{Map, Value, json};

/// Stands for dnsproxy: it rejects the one bad upstream of the Go tests.
pub struct Factory;

impl ClientUpstreams for Factory {
    fn validate(&self, upstreams: &[String]) -> Result<(), agh_base::Error> {
        let errors: Vec<_> = upstreams
            .iter()
            .enumerate()
            .filter(|(_, u)| u.starts_with("bad://"))
            .map(|(i, _)| {
                format!(
                    "parsing error at index {i}: cannot prepare the upstream: unsupported url scheme: bad"
                )
            })
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(agh_base::Error::msg(errors.join("\n")))
        }
    }

    fn build(
        &self,
        _upstreams: &[String],
        _common: &CommonUpstreamConfig,
        cache_enabled: bool,
        cache_size: u32,
        _client_name: &str,
    ) -> Option<Arc<CustomUpstreamConfig>> {
        Some(Arc::new(CustomUpstreamConfig::new(
            Routes::default(),
            cache_enabled,
            cache_size as usize,
        )))
    }
}

#[derive(Default)]
struct Dhcp {
    leases: Vec<(Addr, String)>,
    hosts: BTreeMap<Addr, String>,
    macs: BTreeMap<Addr, Vec<u8>>,
}

#[derive(Default)]
struct SharedDhcp(Mutex<Dhcp>);

impl ClientDhcp for SharedDhcp {
    fn leases(&self) -> Vec<(Addr, String)> {
        self.0.lock().unwrap().leases.clone()
    }

    fn host_by_ip(&self, ip: &Addr) -> Option<String> {
        self.0.lock().unwrap().hosts.get(ip).cloned()
    }

    fn mac_by_ip(&self, ip: &Addr) -> Option<Vec<u8>> {
        self.0.lock().unwrap().macs.get(ip).cloned()
    }
}

#[derive(Default)]
struct Arp {
    neighbors: Mutex<Vec<(Addr, String)>>,
    error: Mutex<String>,
}

impl ArpSource for Arp {
    fn refresh(&self) -> Result<(), agh_base::Error> {
        let error = self.error.lock().unwrap().clone();
        if error.is_empty() {
            Ok(())
        } else {
            Err(agh_base::Error::msg(error))
        }
    }

    fn neighbors(&self) -> Vec<(Addr, String)> {
        self.neighbors.lock().unwrap().clone()
    }
}

struct Env {
    storage: Storage,
    dhcp: Arc<SharedDhcp>,
    arp: Arc<Arp>,
    hosts: mpsc::SyncSender<Arc<DefaultStorage>>,
    configs: Vec<Arc<CustomUpstreamConfig>>,
}

impl Env {
    fn new(runtime_source_dhcp: bool) -> Self {
        let dhcp = Arc::new(SharedDhcp::default());
        let arp = Arc::new(Arp::default());
        let (hosts, updates) = mpsc::sync_channel(0);
        let mut config = StorageConfig::new(Arc::new(Factory));
        config.dhcp = dhcp.clone();
        config.arp = Some(arp.clone());
        config.hosts = Some(updates);
        config.runtime_source_dhcp = runtime_source_dhcp;
        let storage = Storage::new(config).unwrap();
        storage.start();

        Self {
            storage,
            dhcp,
            arp,
            hosts,
            configs: Vec::new(),
        }
    }
}

fn text<'a>(op: &'a Value, key: &str) -> &'a str {
    op[key].as_str().unwrap_or("")
}

fn items(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn strings(v: &Value) -> Vec<String> {
    items(v)
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

fn addr(s: &str) -> Addr {
    if s.is_empty() {
        Addr::default()
    } else {
        Addr::parse(s).unwrap()
    }
}

fn mac(s: &str) -> Vec<u8> {
    FindParams::parse(s).unwrap().mac.unwrap()
}

pub fn uid_text(n: u64) -> String {
    if n == 0 {
        String::new()
    } else {
        format!("00000000-0000-7000-8000-{n:012}")
    }
}

fn error_text(r: Result<(), agh_base::Error>) -> Value {
    json!({"err": r.err().map_or(String::new(), |e| e.to_string())})
}

fn persistent(input: &Value) -> Result<PersistentClient, agh_base::Error> {
    let mut c = PersistentClient::new(
        text(input, "name"),
        uid_text(input["uid"].as_u64().unwrap_or(0)),
    );
    c.tags = strings(&input["tags"]);
    c.upstreams = strings(&input["upstreams"]);
    c.use_own_settings = input["use_own_settings"].as_bool().unwrap_or(false);
    c.filtering_enabled = input["filtering_enabled"].as_bool().unwrap_or(false);
    c.parental_enabled = input["parental_enabled"].as_bool().unwrap_or(false);
    c.set_ids(strings(&input["ids"]))?;

    Ok(c)
}

fn whois_value(info: Option<&WhoisInfo>) -> Value {
    let Some(info) = info else {
        return Value::Null;
    };
    let mut fields = Map::new();
    for (name, value) in [
        ("city", &info.city),
        ("country", &info.country),
        ("orgname", &info.orgname),
    ] {
        if !value.is_empty() {
            fields.insert(name.to_owned(), json!(value));
        }
    }

    Value::Object(fields)
}

fn whois_input(v: &Value) -> Option<WhoisInfo> {
    v.is_object().then(|| WhoisInfo {
        city: text(v, "city").to_owned(),
        country: text(v, "country").to_owned(),
        orgname: text(v, "orgname").to_owned(),
    })
}

fn runtime_view(c: &RuntimeClient) -> Value {
    let (source, host) = c.info();

    json!({
        "ip": c.addr().to_string(),
        "source": source.as_str(),
        "host": host,
        "whois": whois_value(c.whois().as_ref()),
    })
}

fn parse_id(id: &str) -> Value {
    let params = match FindParams::parse(id) {
        Ok(p) => p,
        Err(e) => return json!({"err": e.to_string()}),
    };
    let mut out = Map::new();
    out.insert("err".into(), json!(""));
    if let Some(v) = params.client_id {
        out.insert("client_id".into(), json!(v));
    }
    if let Some(v) = params.remote_ip {
        out.insert("ip".into(), json!(v.to_string()));
    }
    if let Some(v) = params.subnet {
        out.insert("subnet".into(), json!(v.to_string()));
    }
    if let Some(v) = params.mac {
        let text: Vec<_> = v.iter().map(|b| format!("{b:02x}")).collect();
        out.insert("mac".into(), json!(text.join(":")));
    }

    Value::Object(out)
}

/// Answers WHOIS queries with the given data and records the servers.
struct Dialer {
    data: Mutex<Vec<u8>>,
    error: String,
    dialed: Mutex<VecDeque<String>>,
}

impl Dialer {
    fn new(data: &str, error: &str) -> Arc<Self> {
        Arc::new(Self {
            data: Mutex::new(data.as_bytes().to_vec()),
            error: error.to_owned(),
            dialed: Mutex::new(VecDeque::new()),
        })
    }

    fn take(&self) -> Vec<String> {
        self.dialed.lock().unwrap().drain(..).collect()
    }
}

impl WhoisDialer for Dialer {
    fn query(
        &self,
        server: &str,
        _target: &str,
        _timeout: Duration,
        max: usize,
    ) -> Result<Vec<u8>, agh_base::Error> {
        self.dialed.lock().unwrap().push_back(server.to_owned());
        if !self.error.is_empty() {
            return Err(agh_base::Error::msg(self.error.clone()));
        }
        let data = self.data.lock().unwrap();

        Ok(data[..data.len().min(max)].to_vec())
    }
}

struct Names {
    host: String,
    error: String,
    calls: AtomicUsize,
}

impl Exchanger for Names {
    fn exchange(&self, _ip: &Addr) -> (String, Duration, Option<agh_base::Error>) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let error = (!self.error.is_empty()).then(|| agh_base::Error::msg(self.error.clone()));

        (self.host.clone(), Duration::ZERO, error)
    }
}

struct Updates(mpsc::Sender<Value>);

impl AddressUpdater for Updates {
    fn update_address(&self, ip: &Addr, host: &str, info: Option<&WhoisInfo>) {
        let info = whois_value(info);
        let _ = self
            .0
            .send(json!({"ip": ip.to_string(), "host": host, "info": info}));
    }
}

fn process(op: &Value) -> Value {
    let (sender, updates) = mpsc::channel();
    let names = Arc::new(Names {
        host: text(op, "rdns_host").to_owned(),
        error: text(op, "rdns_err").to_owned(),
        calls: AtomicUsize::new(0),
    });
    let dialer = Dialer::new(text(op, "whois_data"), text(op, "whois_err"));
    let mut config = Config::new(Arc::new(Updates(sender)));
    config.private_subnets = Arc::new(|ip: &Addr| is_locally_served(ip.clone()));
    config.use_private_rdns = op["use_private_rdns"].as_bool().unwrap();
    if op["use_rdns"].as_bool().unwrap() {
        config.rdns = Arc::new(Rdns::new(
            names.clone(),
            DEFAULT_CACHE_SIZE,
            DEFAULT_CACHE_TTL,
        ));
    }
    if op["use_whois"].as_bool().unwrap() {
        config.whois = Arc::new(Resolver::new(ResolverConfig::default(), dialer.clone()));
    }
    let processor = DefaultAddrProc::new(config);
    processor.process(addr(text(op, "ip")));
    let update = updates.recv_timeout(Duration::from_secs(5)).unwrap();
    processor.close().unwrap();

    json!({
        "update": update,
        "rdns_calls": names.calls.load(Ordering::SeqCst),
        "whois_dials": dialer.take(),
    })
}

#[derive(Default)]
struct Applied {
    name: String,
    tags: Vec<String>,
    filtering: bool,
    parental: bool,
}

impl FilterSettings for Applied {
    fn set_blocked_services(&mut self, _services: Option<&Arc<dyn std::any::Any + Send + Sync>>) {}

    fn set_client(&mut self, name: &str, tags: &[String]) {
        name.clone_into(&mut self.name);
        self.tags = tags.to_vec();
    }

    fn set_own_settings(&mut self, own: OwnSettings<'_>) {
        self.filtering = own.filtering_enabled;
        self.parental = own.parental_enabled;
    }
}

/// State of one case.
#[derive(Default)]
pub struct Replay {
    env: Option<Env>,
    whois: Option<(Resolver, Arc<Dialer>)>,
    processor: Option<Box<dyn AddressProcessor>>,
}

impl Replay {
    fn env(&mut self) -> &mut Env {
        self.env.as_mut().expect("new_storage comes first")
    }

    /// Runs one operation of the case of `go_test`.
    pub fn op(&mut self, go_test: &str, op: &Value) -> Value {
        match text(op, "op") {
            "new_storage" => {
                self.env = Some(Env::new(op["runtime_source_dhcp"].as_bool().unwrap()));
                Value::Null
            }
            "add" => {
                let r = persistent(&op["client"]).and_then(|c| self.env().storage.add(c));
                error_text(r)
            }
            "update" => {
                let target = text(op, "target");
                let r =
                    persistent(&op["client"]).and_then(|c| self.env().storage.update(target, c));
                error_text(r)
            }
            "remove" => json!(self.env().storage.remove_by_name(text(op, "name"))),
            "find" => {
                let Ok(params) = FindParams::parse(text(op, "id")) else {
                    return json!("bad");
                };
                json!(
                    self.env()
                        .storage
                        .find(&params)
                        .map(|c| c.name().to_owned())
                )
            }
            "find_loose" => {
                let ip = addr(text(op, "ip"));
                let found = self.env().storage.find_loose(&ip, text(op, "id"));
                json!(found.map(|c| c.name().to_owned()))
            }
            "range_by_name" => {
                let mut out = Vec::new();
                self.env().storage.range_by_name(|c| {
                    out.push(json!({"name": c.name(), "uid": c.uid(), "ids": c.identifiers()}));
                    true
                });
                Value::Array(out)
            }
            "size" => json!(self.env().storage.size()),
            "allowed_tags" => json!(self.env().storage.allowed_tags()),
            "set_ids" => {
                let mut c = PersistentClient::default();
                error_text(c.set_ids(strings(&op["ids"])))
            }
            "parse_id" => parse_id(text(op, "id")),
            "set_hosts" => {
                let mut hosts = DefaultStorage::new();
                for (ip, names) in op["records"].as_object().unwrap() {
                    hosts.add(Record {
                        addr: addr(ip),
                        names: strings(names),
                        ..Record::default()
                    });
                }
                let hosts = Arc::new(hosts);
                // The second one is received after the first one is applied.
                for _ in 0..2 {
                    self.env().hosts.send(hosts.clone()).unwrap();
                }
                Value::Null
            }
            "client_runtime" => {
                let ip = addr(text(op, "ip"));
                self.env()
                    .storage
                    .client_runtime(&ip)
                    .as_ref()
                    .map_or(Value::Null, runtime_view)
            }
            "range_runtime" => {
                let mut out = Vec::new();
                self.env().storage.range_runtime(|c| {
                    out.push(runtime_view(c));
                    true
                });
                out.sort_by(|a, b| a["ip"].as_str().cmp(&b["ip"].as_str()));
                Value::Array(out)
            }
            "reload_arp" => {
                let env = self.env();
                *env.arp.neighbors.lock().unwrap() = items(&op["neighbors"])
                    .iter()
                    .map(|n| (addr(text(n, "ip")), text(n, "name").to_owned()))
                    .collect();
                text(op, "refresh_err").clone_into(&mut env.arp.error.lock().unwrap());
                env.storage.reload_arp();
                Value::Null
            }
            "await_periodic_arp" => periodic(&addr(text(op, "ip"))),
            "update_address" => {
                let ip = addr(text(op, "ip"));
                let info = whois_input(&op["whois"]);
                self.env()
                    .storage
                    .update_address(&ip, text(op, "host"), info.as_ref());
                Value::Null
            }
            "set_dhcp" => {
                let env = self.env();
                let mut dhcp = env.dhcp.0.lock().unwrap();
                dhcp.leases = items(&op["leases"])
                    .iter()
                    .map(|l| (addr(text(l, "ip")), text(l, "host").to_owned()))
                    .collect();
                let pairs = |key: &str| {
                    op[key]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(ip, v)| (addr(ip), v.as_str().unwrap().to_owned()))
                        .collect::<Vec<_>>()
                };
                dhcp.hosts = pairs("host_by_ip").into_iter().collect();
                dhcp.macs = pairs("mac_by_ip")
                    .into_iter()
                    .map(|(ip, m)| (ip, mac(&m)))
                    .collect();
                Value::Null
            }
            "update_dhcp" => {
                self.env().storage.update_dhcp();
                Value::Null
            }
            "apply_filtering" => {
                let mut s = Applied {
                    filtering: true,
                    ..Applied::default()
                };
                let ip = addr(text(op, "ip"));
                self.env()
                    .storage
                    .apply_client_filtering(text(op, "client_id"), &ip, &mut s);
                json!({"name": s.name, "tags": s.tags, "filtering": s.filtering, "parental": s.parental})
            }
            "custom_upstream_config" => {
                let ip = addr(text(op, "ip"));
                let env = self.env();
                let Some(config) = env
                    .storage
                    .custom_upstream_config(text(op, "client_id"), &ip)
                else {
                    return Value::Null;
                };
                let known = env.configs.iter().position(|c| Arc::ptr_eq(c, &config));
                let n = known.unwrap_or_else(|| {
                    env.configs.push(config);
                    env.configs.len() - 1
                });
                json!(n)
            }
            "update_common_upstream_config" => {
                self.env()
                    .storage
                    .update_common_upstream_config(CommonUpstreamConfig {
                        upstream_timeout: Duration::from_millis(op["timeout_ms"].as_u64().unwrap()),
                        ..CommonUpstreamConfig::default()
                    });
                Value::Null
            }
            "process" => process(op),
            "close" => {
                let processor = self.processor.get_or_insert_with(|| {
                    if go_test == "TestEmptyAddrProc" {
                        Box::new(EmptyAddrProc)
                    } else {
                        let (sender, _) = mpsc::channel();
                        Box::new(DefaultAddrProc::new(Config::new(Arc::new(Updates(sender)))))
                    }
                });
                error_text(processor.close())
            }
            "process_after_close" => {
                self.processor.as_ref().unwrap().process(addr("1.2.3.4"));
                Value::Null
            }
            "whois_process" => {
                let data = match op["data_hex"].as_str() {
                    Some(hex) => (0..hex.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                        .collect(),
                    None => text(op, "data").as_bytes().to_vec(),
                };
                let (resolver, dialer) = self.whois.get_or_insert_with(|| {
                    let dialer = Dialer::new("", "");
                    let resolver = Resolver::new(
                        ResolverConfig {
                            server_addr: "stub.whois.test".to_owned(),
                            port: 43,
                            timeout: Duration::from_secs(5),
                            max_conn_read_size: 1024,
                            max_redirects: 3,
                            cache_size: 100,
                            max_info_len: 250,
                            cache_ttl: Duration::from_secs(3600),
                        },
                        dialer.clone(),
                    );
                    (resolver, dialer)
                });
                *dialer.data.lock().unwrap() = data;
                let (info, changed) = resolver.process_at(&addr(text(op, "ip")), Instant::now());
                json!({"info": whois_value(info.as_ref()), "changed": changed, "dials": dialer.take()})
            }
            other => panic!("unknown operation {other:?}"),
        }
    }
}

struct LateArp;

impl ArpSource for LateArp {
    fn refresh(&self) -> Result<(), agh_base::Error> {
        Ok(())
    }

    fn neighbors(&self) -> Vec<(Addr, String)> {
        vec![(addr("1.1.1.1"), "client_one".to_owned())]
    }
}

/// A storage whose first neighbors arrive with the periodic reload.
fn periodic(ip: &Addr) -> Value {
    let arp = Arc::new(LateArp);
    let mut config = StorageConfig::new(Arc::new(Factory));
    config.arp = Some(arp);
    config.arp_clients_update_period = Duration::from_millis(10);
    let storage = Storage::new(config).unwrap();
    // The reload of the constructor is undone, so only the thread can add it.
    storage.add_from_hosts(&DefaultStorage::new());
    storage.start();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(c) = storage.client_runtime(ip) {
            return runtime_view(&c);
        }
        assert!(Instant::now() < deadline, "no periodic ARP update");
        std::thread::sleep(Duration::from_millis(1));
    }
}
