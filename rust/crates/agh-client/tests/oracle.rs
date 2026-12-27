//! The client scripts of `rust/oracle/client/cases.jsonl`, compared with the Go
//! results in `golden.jsonl`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod replay;

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agh_base::{Error, netip::Addr};
use agh_client::whois::{Resolver, ResolverConfig, WhoisDialer};
use agh_client::{
    ArpSource, ClientDhcp, FilterSettings, FindParams, OwnSettings, PersistentClient, Storage,
    StorageConfig,
};
use serde_json::{Value, json};

const CASES: &str = include_str!("../../../oracle/client/cases.jsonl");
const GOLDENS: &str = include_str!("../../../oracle/client/golden.jsonl");

type Services = Vec<String>;

fn items(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

fn strings(v: &Value) -> Vec<String> {
    items(v)
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

fn addr(s: &str) -> Addr {
    Addr::parse(s).unwrap()
}

struct Leases(Vec<Value>);

impl ClientDhcp for Leases {
    fn leases(&self) -> Vec<(Addr, String)> {
        let lease = |l: &Value| (addr(text(l, "ip")), text(l, "hostname").to_owned());

        self.0.iter().map(lease).collect()
    }

    fn host_by_ip(&self, ip: &Addr) -> Option<String> {
        self.leases()
            .into_iter()
            .find(|(a, _)| a == ip)
            .map(|(_, host)| host)
    }

    fn mac_by_ip(&self, ip: &Addr) -> Option<Vec<u8>> {
        let lease = self.0.iter().find(|l| addr(text(l, "ip")) == *ip)?;

        FindParams::parse(text(lease, "mac")).ok()?.mac
    }
}

struct Neighbors(Vec<(Addr, String)>);

impl ArpSource for Neighbors {
    fn refresh(&self) -> Result<(), Error> {
        Ok(())
    }

    fn neighbors(&self) -> Vec<(Addr, String)> {
        self.0.clone()
    }
}

#[derive(Default)]
struct Settings {
    blocked_services: Option<Services>,
    client_name: String,
    client_tags: Option<Vec<String>>,
    filtering: bool,
    safe_search: bool,
    safe_browsing: bool,
    parental: bool,
}

impl FilterSettings for Settings {
    fn set_blocked_services(&mut self, services: Option<&Arc<dyn std::any::Any + Send + Sync>>) {
        self.blocked_services = services.and_then(|s| s.downcast_ref::<Services>().cloned());
    }

    fn set_client(&mut self, name: &str, tags: &[String]) {
        name.clone_into(&mut self.client_name);
        self.client_tags = Some(tags.to_vec());
    }

    fn set_own_settings(&mut self, own: OwnSettings<'_>) {
        self.filtering = own.filtering_enabled;
        self.safe_search = own.safe_search_enabled;
        self.safe_browsing = own.safe_browsing_enabled;
        self.parental = own.parental_enabled;
    }
}

struct Replies {
    replies: Mutex<VecDeque<Vec<u8>>>,
    dialed: Mutex<Vec<String>>,
}

impl WhoisDialer for Replies {
    fn query(&self, server: &str, _: &str, _: Duration, _: usize) -> Result<Vec<u8>, Error> {
        self.dialed.lock().unwrap().push(server.to_owned());
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| Error::msg("no reply"))
    }
}

fn whois(step: &Value) -> Value {
    let dialer = Arc::new(Replies {
        replies: Mutex::new(
            strings(&step["whois_replies"])
                .into_iter()
                .map(String::into_bytes)
                .collect(),
        ),
        dialed: Mutex::default(),
    });
    let config = ResolverConfig {
        server_addr: "stub.whois.test".to_owned(),
        max_conn_read_size: 4096,
        max_redirects: 3,
        max_info_len: 64,
        ..ResolverConfig::default()
    };
    let resolver = Resolver::new(config, dialer.clone());
    let (info, changed) = resolver.process_at(&addr(text(step, "ip")), Instant::now());
    let info = info.map(|info| {
        let fields: BTreeMap<_, _> = [
            ("city", info.city),
            ("country", info.country),
            ("orgname", info.orgname),
        ]
        .into_iter()
        .filter(|(_, v)| !v.is_empty())
        .collect();

        json!(fields)
    });

    json!({"info": info, "changed": changed, "dialed": dialer.dialed.lock().unwrap().clone()})
}

fn client(input: &Value, uid: &mut u64) -> PersistentClient {
    *uid += 1;
    let flag = |key: &str| input[key].as_bool().unwrap_or(false);
    let mut c = PersistentClient::new(text(input, "name"), replay::uid_text(*uid));
    c.set_ids(strings(&input["ids"])).unwrap();
    c.tags = strings(&input["tags"]);
    c.upstreams = strings(&input["upstreams"]);
    c.use_own_settings = flag("use_own_settings");
    c.filtering_enabled = flag("filtering_enabled");
    c.safe_search_enabled = flag("safe_search_enabled");
    c.safe_browsing_enabled = flag("safe_browsing_enabled");
    c.parental_enabled = flag("parental_enabled");
    c.use_own_blocked_services = flag("use_own_blocked_services");
    c.ignore_query_log = flag("ignore_querylog");
    c.ignore_statistics = flag("ignore_statistics");
    c.blocked_services = Some(Arc::new(strings(&input["blocked_services"])));

    c
}

fn view(c: Option<&PersistentClient>) -> Value {
    let Some(c) = c else {
        return Value::Null;
    };
    let services = c
        .blocked_services
        .as_ref()
        .and_then(|s| s.downcast_ref::<Services>());

    json!({
        "blocked_services": services,
        "filtering_enabled": c.filtering_enabled,
        "ids": c.identifiers(),
        "ignore_querylog": c.ignore_query_log,
        "ignore_statistics": c.ignore_statistics,
        "name": c.name(),
        "parental_enabled": c.parental_enabled,
        "safe_browsing_enabled": c.safe_browsing_enabled,
        "safe_search_enabled": c.safe_search_enabled,
        "tags": c.tags,
        "uid": c.uid(),
        "upstreams": c.upstreams,
        "use_own_blocked_services": c.use_own_blocked_services,
        "use_own_settings": c.use_own_settings,
    })
}

fn result(r: Result<(), Error>) -> Value {
    match r {
        Ok(()) => json!({"ok": true}),
        Err(e) => json!({"err": e.to_string()}),
    }
}

fn run(input: &Value) -> Value {
    let payload = &input["client"];
    let mut uid = 0;
    let mut config = StorageConfig::new(Arc::new(replay::Factory));
    config.dhcp = Arc::new(Leases(items(&payload["dhcp_leases"]).to_vec()));
    config.arp = Some(Arc::new(Neighbors(
        items(&payload["arp_neighbors"])
            .iter()
            .map(|n| (addr(text(n, "ip")), text(n, "name").to_owned()))
            .collect(),
    )));
    config.initial_clients = items(&payload["initial_clients"])
        .iter()
        .map(|c| client(c, &mut uid))
        .collect();
    config.runtime_source_dhcp = true;
    let storage = Storage::new(config).unwrap();
    storage.update_dhcp();

    let find = |id: &str| storage.find(&FindParams::parse(id).unwrap());
    let steps: Vec<_> = items(&payload["steps"])
        .iter()
        .map(|step| match text(step, "op") {
            "find" => json!({"ok": view(find(text(step, "id")).as_ref())}),
            "find_loose" => {
                let found = storage.find_loose(&addr(text(step, "ip")), text(step, "client_id"));
                json!({"ok": view(found.as_ref())})
            }
            "add" => result(storage.add(client(&step["client"], &mut uid))),
            "update" => result(storage.update(
                text(step, "target_name"),
                client(&step["client"], &mut uid),
            )),
            "remove_by_name" => {
                json!({"ok": storage.remove_by_name(text(step, "target_name"))})
            }
            "apply_filtering" => {
                let mut s = Settings {
                    filtering: true,
                    ..Settings::default()
                };
                storage.apply_client_filtering(
                    text(step, "client_id"),
                    &addr(text(step, "ip")),
                    &mut s,
                );
                json!({"ok": {
                    "blocked_services": s.blocked_services,
                    "client_name": s.client_name,
                    "client_tags": s.client_tags,
                    "filtering": s.filtering,
                    "parental": s.parental,
                    "safe_browsing": s.safe_browsing,
                    "safe_search": s.safe_search,
                }})
            }
            "whois_parse" => json!({"ok": whois(step)}),
            op => panic!("unknown operation {op:?}"),
        })
        .collect();

    let mut persistent = Vec::new();
    storage.range_by_name(|c| {
        persistent.push(view(Some(c)));
        true
    });
    let mut runtime = Vec::new();
    storage.range_runtime(|c| {
        let (source, host) = c.info();
        runtime.push(json!({"ip": c.addr().to_string(), "source": source.as_str(), "host": host}));
        true
    });
    let list = |v: Vec<Value>| if v.is_empty() { Value::Null } else { json!(v) };

    json!({"persistent": list(persistent), "runtime": list(runtime), "steps": steps})
}

#[test]
fn client_scripts_give_the_go_results() {
    assert_eq!(CASES.lines().count(), 5);
    assert_eq!(GOLDENS.lines().count(), 5);
    for (case, golden) in CASES.lines().zip(GOLDENS.lines()) {
        let case: Value = serde_json::from_str(case).unwrap();
        let golden: Value = serde_json::from_str(golden).unwrap();
        assert_eq!(run(&case), golden, "{}", case["case_id"]);
    }
}
