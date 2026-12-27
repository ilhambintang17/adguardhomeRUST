//! Differential tests against the Go server: the fixed cases of
//! `rust/oracle/dnsforward` and random ones with a fixed seed.  The random
//! phase runs `AGH_FUZZ_SECS` seconds (default 10), seeded by `AGH_FUZZ_SEED`.
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use agh_client::{
    ClientUpstreams, CommonUpstreamConfig, Opaque, PersistentClient, Storage, StorageConfig,
};
use agh_dnsforward::{ClientStorage, Clients, CustomUpstream, Query, Transport};
use agh_dnsmsg::{CLASS_INET, Msg, RData, fqdn};
use agh_dnsproxy::{CustomUpstreamConfig, PlainUpstream, Protocol, Routes, Upstream};
use serde_json::{Map, Value, json};
use support::*;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn message(q: &Value) -> Msg {
    let qtype = q["qtype"].as_u64().unwrap_or(1) as u16;
    let mut msg = Msg::default();
    msg.set_question(fqdn(q["host"].as_str().unwrap_or("")), qtype);
    msg.id = 42;
    msg.question[0].qclass = CLASS_INET;
    msg
}

fn set_response(step: &mut Map<String, Value>, resp: &Msg) {
    step.insert("rcode".into(), resp.rcode.into());
    let mut answers = Vec::new();
    let mut cnames = Vec::new();
    for record in &resp.answer {
        let mut text = Vec::new();
        record.text(&mut text);
        answers.push(Value::from(String::from_utf8_lossy(&text).into_owned()));
        if let RData::Cname(target) = &record.data {
            cnames.push(Value::from(String::from_utf8_lossy(target).into_owned()));
        }
    }
    if !answers.is_empty() {
        step.insert("answers".into(), answers.into());
    }
    if !cnames.is_empty() {
        step.insert("cnames".into(), cnames.into());
    }
    if let Ok(raw) = resp.pack() {
        step.insert("raw_packet".into(), raw.into());
    }
}

/// Counts of the statistics entries, in the terms of the HTTP response.
fn stats_summary(entries: &[agh_dnsforward::StatsEntry], names: &HashMap<String, String>) -> Value {
    use agh_dnsforward::StatsResult as R;
    let mut top: [std::collections::BTreeMap<String, u64>; 4] = Default::default();
    let count = |r: R| entries.iter().filter(|e| e.result == r).count();
    for e in entries {
        let domain = String::from_utf8_lossy(&e.domain).into_owned();
        let index = usize::from(e.result != R::NotFiltered);
        *top[index].entry(domain).or_default() += 1;
        *top[2].entry(e.client.clone()).or_default() += 1;
        for s in e.upstream_stats.iter().filter(|s| !s.cached && !s.failed) {
            let name = names.get(&s.address).map_or("stub-upstream", |n| n);
            *top[3].entry(name.to_owned()).or_default() += 1;
        }
    }
    let [queried, blocked, clients, upstreams] = top;
    json!({
        "num_dns_queries": entries.len(),
        "num_blocked_filtering": count(R::Filtered),
        "num_replaced_safebrowsing": count(R::SafeBrowsing),
        "num_replaced_parental": count(R::Parental),
        "num_replaced_safesearch": count(R::SafeSearch),
        "top_queried_domains": queried,
        "top_blocked_domains": blocked,
        "top_clients": clients,
        "top_upstreams_responses": upstreams,
    })
}

/// The same numbers from the statistics of Go.
fn go_stats_summary(stats: &Value) -> Value {
    let mut out = Map::new();
    for key in [
        "num_dns_queries",
        "num_blocked_filtering",
        "num_replaced_safebrowsing",
        "num_replaced_parental",
        "num_replaced_safesearch",
    ] {
        out.insert(key.into(), stats[key].clone());
    }
    for key in [
        "top_queried_domains",
        "top_blocked_domains",
        "top_clients",
        "top_upstreams_responses",
    ] {
        let merged: Map<String, Value> = stats[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_object)
            .flat_map(Clone::clone)
            .collect();
        out.insert(key.into(), merged.into());
    }
    out.into()
}

/// The upstream parser of the client storage: every client with upstreams has
/// the custom stub.
struct StubUpstreams(Arc<dyn Upstream>);

impl ClientUpstreams for StubUpstreams {
    fn validate(&self, _: &[String]) -> Result<(), agh_base::Error> {
        Ok(())
    }

    fn build(
        &self,
        _: &[String],
        _: &CommonUpstreamConfig,
        cache_enabled: bool,
        cache_size: u32,
        _: &str,
    ) -> Option<Opaque> {
        let (routes, errors) = Routes::parse(&["custom-stub"], |_| Ok(self.0.clone()));
        assert!(errors.is_empty());
        let config = CustomUpstreamConfig::new(routes, cache_enabled, cache_size as usize);

        Some(Arc::new(CustomUpstream {
            config: Arc::new(config),
            cache_enabled,
        }))
    }

    fn clear_cache(&self, _: &Opaque) {}
}

/// The real client storage with the persistent clients of a case.
fn case_clients(clients: &Value, custom: &Arc<dyn Upstream>) -> Arc<dyn Clients> {
    let mut config = StorageConfig::new(Arc::new(StubUpstreams(custom.clone())));
    for (i, c) in clients.as_array().into_iter().flatten().enumerate() {
        let name = c["name"].as_str().unwrap_or("");
        let mut client = PersistentClient::new(name, format!("uid-{i}"));
        client.set_ids(support::strings(&c["ids"])).expect("ids");
        client.tags = support::strings(&c["tags"]);
        client.upstreams = support::strings(&c["upstreams"]);
        config.initial_clients.push(client);
    }

    Arc::new(ClientStorage(Arc::new(
        Storage::new(config).expect("storage"),
    )))
}

/// The caches round the remaining time down to whole seconds, so an answer of
/// a cache may have one second less on either side.
fn round_ttls(packet: &[u8]) -> Vec<u8> {
    let mut msg = Msg::unpack(packet).expect("packet");
    for record in msg.answer.iter_mut().chain(msg.ns.iter_mut()) {
        if matches!(record.ttl % 10, 9) {
            record.ttl += 1;
        }
    }

    msg.pack().expect("pack")
}

/// Removes the differences a cache brings by itself.
fn normalize_cached(steps: &mut [Value], entries: &mut [Value]) {
    for step in steps {
        let Some(raw) = step.get("raw_packet") else {
            continue;
        };
        let raw: Vec<u8> = serde_json::from_value(raw.clone()).expect("bytes");
        step["raw_packet"] = round_ttls(&raw).into();
        if let Some(answers) = step["answers"].as_array_mut() {
            for answer in answers {
                let text = answer.as_str().unwrap_or("");
                *answer = text
                    .replace("\t59\t", "\t60\t")
                    .replace("\t9\t", "\t10\t")
                    .into();
            }
        }
    }
    for entry in entries {
        for key in ["Answer", "OrigAnswer"] {
            if let Some(text) = entry[key].as_str() {
                entry[key] = round_ttls(&unbase64(text)).into();
            }
        }
    }
}

async fn run_case(case: &Value) -> (Vec<Value>, Vec<Value>, Value) {
    let spec = &case["dnsforward"];
    let filter = Arc::new(FakeFilter::new(&spec["filtering"], &spec["clients"]));
    let upstream = stub(spec["stub_records"].clone()).await;
    // The other stubs of the oracle, by the names it gives them.
    let timeout = Duration::from_millis(spec["upstream_timeout_ms"].as_u64().unwrap_or(2000));
    let mut names = HashMap::new();
    let mut extra = HashMap::new();
    for (name, key) in [
        ("fallback-stub", "fallback_records"),
        ("custom-stub", "custom_records"),
    ] {
        if spec[key].is_array() {
            let addr = stub(spec[key].clone()).await;
            let upstream: Arc<dyn Upstream> = Arc::new(PlainUpstream::udp(addr, timeout));
            names.insert(upstream.address().to_owned(), name.to_owned());
            extra.insert(name, upstream);
        }
    }
    let mut config = config_from(spec);
    let fallbacks: Vec<_> = extra.get("fallback-stub").cloned().into_iter().collect();
    config.fallbacks = fallbacks.iter().map(|u| u.address().to_owned()).collect();
    let clients = extra
        .get("custom-stub")
        .map(|u| case_clients(&spec["clients"], u));
    let (ecs, ecs_override) = (config.ecs, config.ecs_override);
    let world = world_proxy(
        config,
        upstream,
        filter,
        |parts| {
            parts.dhcp = Arc::new(leases(spec));
            parts.clients = clients;
        },
        timeout,
        |proxy| {
            proxy.fallbacks = fallbacks;
            proxy.ecs = ecs;
            proxy.ecs_override = ecs_override;
            proxy.dnssec = spec["dnssec"] == json!(true);
            if spec["cache"] == json!(true) {
                proxy.cache_size = 4 * 1024 * 1024;
            }
        },
    );
    world.log.names.lock().expect("lock").clone_from(&names);
    let server_name = spec["server_name"].as_str().unwrap_or("");

    let mut steps = Vec::new();
    for q in spec["queries"].as_array().into_iter().flatten() {
        let mut step = Map::new();
        let before = world.log.reasons.lock().expect("lock").len();
        if q["via_udp"] == json!(true) {
            let req = request(message(q), Protocol::Udp, "127.0.0.1:50001");
            match world.proxy.handle(req).await {
                Some(resp) => set_response(&mut step, &resp),
                None => {
                    step.insert("dropped".into(), true.into());
                }
            }
        } else {
            let peer = q["remote_addr"].as_str().unwrap_or("127.0.0.1:50000");
            let id = q["client_id"].as_str().unwrap_or("");
            let mut transport = Transport::default();
            let protocol = match q["proto"].as_str().unwrap_or("udp") {
                "tcp" => Protocol::Tcp,
                "dnscrypt" => Protocol::Dnscrypt,
                "tls" => {
                    transport.tls_server_name = Some(if id.is_empty() {
                        server_name.to_owned()
                    } else {
                        format!("{id}.{server_name}")
                    });
                    Protocol::Tls
                }
                "https" => {
                    transport.path_client_id = (!id.is_empty()).then(|| id.to_owned());
                    Protocol::Https
                }
                _ => Protocol::Udp,
            };
            let req = request(message(q), protocol, peer);
            let client_id = id.to_lowercase();
            let (blocked, rule) = world
                .server
                .is_blocked_client(Some(req.peer.ip()), &client_id);
            if blocked {
                step.insert("blocked_client".into(), true.into());
                if !rule.is_empty() {
                    step.insert("blocked_rule".into(), rule.into());
                }
            }
            let outcome = world
                .server
                .serve(
                    &world.proxy,
                    Query {
                        message: req.message,
                        protocol,
                        peer: req.peer,
                        local: req.local,
                        transport,
                        is_private_client: q["private"] == json!(true),
                        requested_private_rdns: q["private_rdns"]
                            .as_str()
                            .map(|s| agh_base::netip::Prefix::parse(s).expect("prefix")),
                        trace: true,
                    },
                )
                .await;
            if !outcome.trace.is_empty() {
                step.insert("trace".into(), outcome.trace.into());
            }
            let dropped = outcome.response.is_none()
                && outcome.error.is_none()
                && matches!(protocol, Protocol::Udp | Protocol::Dnscrypt);
            if dropped {
                step.insert("dropped".into(), true.into());
            }
            if outcome.error.is_some() {
                step.insert("error".into(), true.into());
            }
            if let Some(resp) = &outcome.response {
                set_response(&mut step, resp);
            }
        }
        let reasons = world.log.reasons.lock().expect("lock");
        if reasons.len() > before
            && let Some((reason, result)) = reasons.last()
        {
            step.insert("reason".into(), reason.name().into());
            step.insert("result".into(), result.clone());
        }
        steps.push(step.into());
    }
    let entries = world.log.entries.lock().expect("lock").clone();
    let stats = stats_summary(&world.stats.0.lock().expect("lock"), &names);

    (steps, entries, stats)
}

/// Brings a step of Go to the form compared: error texts of upstreams differ,
/// and empty values are left out.
fn go_step(step: &Value) -> Value {
    let mut out = step.as_object().cloned().unwrap_or_default();
    out.retain(|_, v| !v.is_null() && *v != json!(false));
    if out.contains_key("error") {
        out.insert("error".into(), true.into());
    }
    if let Some(raw) = out.get("raw_packet").and_then(Value::as_str) {
        out.insert("raw_packet".into(), unbase64(raw).into());
    }
    out.into()
}

fn unbase64(text: &str) -> Vec<u8> {
    const ABC: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut acc, mut bits, mut out) = (0_u32, 0, Vec::new());
    for v in text.chars().filter_map(|c| ABC.find(c)) {
        acc = (acc << 6 | v as u32) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn go_entries(raw: &str) -> Vec<Value> {
    raw.lines()
        .map(|line| {
            let mut v: Value = serde_json::from_str(line).expect("query log line");
            if let Some(o) = v.as_object_mut() {
                o.remove("T");
                o.remove("Elapsed");
            }
            v
        })
        .collect()
}

async fn compare(case: &Value, go: &Value) -> Vec<String> {
    let (mut steps, mut entries, stats) = run_case(case).await;
    let mut diffs = Vec::new();
    let mut go_steps: Vec<Value> = go["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .map(go_step)
        .collect();
    let mut go_log = go_entries(go["querylog_json"].as_str().unwrap_or(""));
    if case["dnsforward"]["cache"] == json!(true) {
        normalize_cached(&mut go_steps, &mut go_log);
        normalize_cached(&mut steps, &mut entries);
    }
    for (i, (want, got)) in go_steps.iter().zip(&steps).enumerate() {
        if want != got {
            let q = &case["dnsforward"]["queries"][i];
            diffs.push(format!("step {i} {q}\n  go   {want}\n  rust {got}"));
        }
    }
    if go_steps.len() != steps.len() {
        diffs.push(format!(
            "{} Go steps, {} Rust steps",
            go_steps.len(),
            steps.len()
        ));
    }
    let want = go_log;
    if want != entries {
        diffs.push(format!(
            "query log\n  go   {}\n  rust {}",
            Value::from(want),
            Value::from(entries)
        ));
    }
    let want = go_stats_summary(&go["stats"]);
    if want != stats {
        diffs.push(format!("stats\n  go   {want}\n  rust {stats}"));
    }
    diffs
}

fn lines(path: &str) -> Vec<Value> {
    std::fs::read_to_string(root().join(path))
        .expect("read cases")
        .lines()
        .map(|l| serde_json::from_str(l).expect("JSON line"))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn fixed_cases_match_go() {
    let cases = lines("rust/oracle/dnsforward/cases.jsonl");
    let golden = lines("rust/oracle/dnsforward/golden.jsonl");
    assert_eq!(cases.len(), golden.len());
    let mut diffs = Vec::new();
    let mut steps = 0;
    for (case, want) in cases.iter().zip(&golden) {
        let found = compare(case, want).await;
        steps += case["dnsforward"]["queries"].as_array().map_or(0, Vec::len);
        diffs.extend(
            found
                .into_iter()
                .map(|d| format!("{}: {d}", case["case_id"])),
        );
    }
    println!("{} fixed cases, {steps} queries", cases.len());
    assert!(
        diffs.is_empty(),
        "{} differences:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bogus_nxdomain_with_ecs_dnssec_keeps_scrubbed_do_bit() {
    let case = json!({
        "case_id": "bogus_nxdomain_ecs_dnssec_scrubbed_do",
        "op": "dnsforward_script",
        "dnsforward": {
            "bogus_nxdomain": ["192.0.2.9/32"],
            "cache": true,
            "dnssec": true,
            "ecs": true,
            "ecs_custom_ip": "1.2.3.4",
            "stub_records": [{"host": "both.test", "a": ["192.0.2.9", "1.2.3.4"]}],
            "queries": [{"host": "both.test", "qtype": 1, "proto": "tls"}]
        }
    });
    let go = Oracle::start().run(&case);
    let raw = go["steps"][0]["raw_packet"]
        .as_str()
        .expect("Go response packet");
    let expected = Msg::unpack(&unbase64(raw)).expect("unpack Go response");
    assert!(expected.edns0().is_some_and(|opt| !opt.do_bit()));

    let diffs = compare(&case, &go).await;
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn filtered_cname_with_dnssec_keeps_do_and_querylog() {
    // The query name passes pre-request filtering; the CNAME target is blocked
    // only after the upstream reply. Repetition also exercises the cache path.
    let case = json!({
        "case_id": "filtered_laptop_lan_cname_dnssec_do",
        "op": "dnsforward_script",
        "dnsforward": {
            "filtering": {
                "block_filters": [{"id": 7, "data": "||blocked.test^\n"}],
                "filtering_enabled": true,
                "protection_enabled": true
            },
            "stub_records": [{"host": "Laptop.LAN", "cname": "blocked.test"}],
            "cache": true,
            "dnssec": true,
            "queries": [
                {"host": "Laptop.LAN", "qtype": 5},
                {"host": "Laptop.LAN", "qtype": 5}
            ]
        }
    });
    let go = Oracle::start().run(&case);
    let raw = go["steps"][0]["raw_packet"]
        .as_str()
        .expect("Go response packet");
    let expected = Msg::unpack(&unbase64(raw)).expect("unpack Go response");
    assert!(
        expected.edns0().is_some_and(|opt| opt.do_bit()),
        "Go oracle response must retain the DNSSEC DO bit"
    );

    let diffs = compare(&case, &go).await;
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ z >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ z >> 31
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn pick<'a>(&mut self, all: &[&'a str]) -> &'a str {
        all[self.below(all.len())]
    }

    fn some(&mut self, all: &[&str], percent: usize) -> Vec<String> {
        all.iter()
            .filter(|_| self.chance(percent))
            .map(|s| (*s).to_owned())
            .collect()
    }
}

const HOSTS: [&str; 18] = [
    "ok.test",
    "blocked.test",
    "sub.blocked.test",
    "alias.test",
    "v4only.test",
    "both.test",
    "rewrite.test",
    "laptop.lan",
    "ghost.lan",
    "Laptop.LAN",
    "child.test",
    "bad.test",
    "hosts.test",
    "use-application-dns.net",
    "healthcheck.adguardhome.test",
    "_dns.resolver.arpa",
    "version.bind",
    "nothing.test",
];

const RULES: [&str; 34] = [
    "||blocked.test^",
    "@@||sub.blocked.test^",
    "||target.test^",
    "||alias.test^$dnstype=AAAA",
    "1.2.3.4",
    "2001:db8::77",
    "192.0.2.9",
    "||192.0.2.1^$dnstype=A",
    "0.0.0.0 bad.test",
    "192.0.2.55 bad.test",
    ":: bad.test",
    "|by-type.test^$dnstype=CNAME",
    "||by-client.test^$client=kids",
    "||ok.test^$client=127.0.0.1",
    "||ok.test^$ctag=device_pc",
    "||both.test^$ctag=user_child",
    "||rewrite.test^$dnsrewrite=NOERROR;A;192.0.2.77",
    "||rewrite.test^$dnsrewrite=NOERROR;A;192.0.2.78",
    "||rewrite.test^$dnsrewrite=NOERROR;AAAA;2001:db8::78",
    "||rewrite.test^$dnsrewrite=NOERROR;MX;10 mail.test",
    "||rewrite.test^$dnsrewrite=NOERROR;TXT;hello",
    "||rewrite.test^$dnsrewrite=NOERROR;SRV;10 20 30 srv.test",
    "||rewrite.test^$dnsrewrite=NOERROR;HTTPS;1 . alpn=h3",
    "||rewrite.test^$dnsrewrite=NOERROR;SVCB;1 svc.test port=8443",
    "||nothing.test^$dnsrewrite=REFUSED",
    "||nothing.test^$dnsrewrite=NXDOMAIN;;",
    "||ghost.lan^$dnsrewrite=NOERROR;A;192.0.2.80",
    "||alias.test^$dnsrewrite=NOERROR;CNAME;ok.test",
    "||v4only.test^$dnsrewrite=target.test",
    "||50.0.0.10.in-addr.arpa^$dnsrewrite=NOERROR;PTR;other.test.",
    "||version.bind^$important",
    "||laptop.lan^",
    "@@||blocked.test^$client=kids",
    "||child.test^$badfilter",
];

fn random_case(rng: &mut Rng) -> Value {
    let mut filtering = json!({
        "filtering_enabled": rng.chance(90),
        "protection_enabled": rng.chance(90),
        // Go drops a last line without a newline, so lists end with one.
        "block_filters": [{"id": 7, "data": format!("{}\n", rng.some(&RULES, 25).join("\n"))}],
        "user_rules": rng.some(&RULES, 10),
        "parental_blocked": rng.some(&["child.test"], 50),
        "sb_blocked": rng.some(&["bad.test"], 50),
        "parental_enabled": rng.chance(50),
        "safe_browsing_enabled": rng.chance(50),
    });
    if rng.chance(30) {
        let allow = rng.some(&["||blocked.test^", "||target.test^", "1.2.3.4"], 50);
        filtering["allow_filters"] = json!([{"id": 9, "data": format!("{}\n", allow.join("\n"))}]);
    }
    if rng.chance(30) {
        filtering["etc_hosts"] =
            json!("192.0.2.44 hosts.test\n2001:db8::44 hosts.test\n192.0.2.45 ok.test\n");
    }
    let mode = rng.pick(&["", "refused", "nxdomain", "null_ip", "custom_ip"]);
    filtering["blocking_mode"] = mode.into();
    if mode == "custom_ip" {
        filtering["blocking_ipv4"] = "198.51.100.1".into();
        filtering["blocking_ipv6"] = "2001:db8::1".into();
    }

    let mut stubs = Vec::new();
    for host in [
        "ok.test",
        "blocked.test",
        "v4only.test",
        "both.test",
        "child.test",
        "bad.test",
        "hosts.test",
        "rewrite.test",
        "target.test",
        "laptop.lan",
        "version.bind",
        "alias.test",
    ] {
        let mut record = json!({"host": host});
        if rng.chance(60) {
            record["a"] = json!(rng.some(&["192.0.2.1", "192.0.2.9", "1.2.3.4"], 50));
        }
        if rng.chance(40) {
            record["aaaa"] = json!(rng.some(&["2001:db8::1", "2001:db8::77", "64:ff9b::1"], 50));
        }
        if rng.chance(20) {
            record["cname"] = rng.pick(&["target.test", "blocked.test", "ok.test"]).into();
        }
        if rng.chance(5) {
            record["rcode"] = json!([2, 3, 5][rng.below(3)]);
        }
        stubs.push(record);
    }

    let mut spec = json!({
        "filtering": filtering,
        "stub_records": stubs,
        "server_name": "dns.example.test",
        "https_ports": [443, 8443],
        "handle_ddr": rng.chance(70),
        "refuse_any": rng.chance(50),
        "aaaa_disabled": rng.chance(20),
        "local_domain": if rng.chance(50) { "lan" } else { "" },
        "clients": [
            {"name": "kids", "ids": ["kid", "198.51.100.0/24"], "tags": ["device_pc"],
             "use_own_settings": rng.chance(70), "filtering_enabled": rng.chance(70),
             "parental_enabled": rng.chance(50), "safe_browsing_enabled": rng.chance(50)},
            {"name": "one", "ids": ["192.0.2.33"], "tags": ["user_child"]},
        ],
    });
    if rng.chance(60) {
        spec["dhcp_leases"] =
            json!([{"ip": "10.0.0.50", "hostname": "laptop", "mac": "aa:bb:cc:dd:ee:50"}]);
    }
    if rng.chance(30) {
        spec["dns64_prefixes"] = json!([rng.pick(&["64:ff9b::/96", "2001:db8:64::/96"])]);
    }
    if rng.chance(20) {
        spec["bogus_nxdomain"] = json!([rng.pick(&["192.0.2.9/32", "1.2.3.0/24"])]);
    }
    if rng.chance(20) {
        spec["disallowed_clients"] =
            json!(rng.some(&["192.0.2.200", "kid", "198.51.100.0/28", "Bad-Kid"], 50));
    } else if rng.chance(10) {
        spec["allowed_clients"] =
            json!(rng.some(&["127.0.0.1", "kid", "198.51.100.0/24", "10.0.0.50"], 50));
    }
    if rng.chance(20) {
        spec["blocked_hosts"] =
            json!(rng.some(&["ok.test", "||both.test^", "*.blocked.test", "@@||x^"], 50));
    }

    let mut queries = Vec::new();
    for _ in 0..1 + rng.below(8) {
        // A, AAAA, CNAME, PTR, MX, TXT, SRV, SVCB, HTTPS, ANY, NS.
        let qtypes = [1, 1, 1, 1, 28, 28, 28, 5, 15, 16, 33, 64, 65, 255, 2];
        let mut q = json!({"host": rng.pick(&HOSTS), "qtype": qtypes[rng.below(qtypes.len())]});
        let proto = rng.pick(&["udp", "udp", "tcp", "dnscrypt", "tls", "https"]);
        if proto != "udp" {
            q["proto"] = proto.into();
        }
        if matches!(proto, "tls" | "https") && rng.chance(50) {
            q["client_id"] = rng.pick(&["kid", "KID", "bad-kid", "other"]).into();
        }
        if rng.chance(40) {
            q["remote_addr"] = rng
                .pick(&[
                    "192.0.2.200:5000",
                    "192.0.2.33:1",
                    "198.51.100.7:9",
                    "10.0.0.50:5",
                    "[2001:db8::20]:5",
                    "127.0.0.1:2",
                ])
                .into();
        }
        // dnsproxy marks every reverse request for a private address and
        // refuses those of public clients before the handler, so only the
        // consistent form is generated.
        if rng.chance(8) {
            q["host"] = "50.0.0.10.in-addr.arpa".into();
            q["qtype"] = 12.into();
            q["private_rdns"] = "10.0.0.50/32".into();
            q["private"] = true.into();
            q["remote_addr"] = rng.pick(&["10.0.0.50:5", "127.0.0.1:2"]).into();
        }
        // The private upstreams are not configured, so the proxy refuses
        // private reverse requests of public clients before the handler.
        queries.push(q);
    }
    spec["queries"] = queries.into();
    random_proxy(rng, &mut spec);

    json!({"op": "dnsforward_script", "dnsforward": spec})
}

/// The settings of the proxy behind the server: cache, ECS, DNSSEC, custom
/// upstreams of clients and a fallback server.
fn random_proxy(rng: &mut Rng, spec: &mut Value) {
    if rng.chance(35) {
        spec["cache"] = true.into();
    }
    if rng.chance(20) {
        spec["ecs"] = true.into();
        if rng.chance(30) {
            spec["ecs_custom_ip"] = rng.pick(&["198.51.100.7", "1.2.3.4", "2001:db8::5"]).into();
        }
    }
    if rng.chance(20) {
        spec["dnssec"] = true.into();
        for record in spec["stub_records"].as_array_mut().into_iter().flatten() {
            if rng.chance(30) {
                record["ad"] = true.into();
            }
        }
    }
    if rng.chance(25) {
        spec["custom_records"] = json!([
            {"host": "ok.test", "a": ["192.0.2.120"]},
            {"host": "blocked.test", "a": ["192.0.2.121"]},
            {"host": "alias.test", "a": ["1.2.3.4"]},
        ]);
        let client = rng.below(2);
        spec["clients"][client]["upstreams"] = json!(["custom-stub"]);
    }
    // A silent upstream costs a timeout, so few cases have one.
    if rng.chance(2) {
        spec["upstream_timeout_ms"] = 300.into();
        spec["fallback_records"] = json!([
            {"host": "ok.test", "a": ["192.0.2.9", "1.2.3.4"]},
            {"host": "nothing.test", "a": ["192.0.2.1"]},
        ]);
        for record in spec["stub_records"].as_array_mut().into_iter().flatten() {
            if record["host"] == "ok.test" {
                record["drop"] = true.into();
            }
        }
    }
    // Repeated questions make the cache answer.
    if rng.chance(50)
        && let Some(queries) = spec["queries"].as_array_mut()
    {
        let again = queries.clone();
        queries.extend(again);
    }
}

struct Oracle {
    child: Child,
    output: BufReader<std::process::ChildStdout>,
}

impl Oracle {
    fn start() -> Self {
        let binary = Path::new(env!("CARGO_TARGET_TMPDIR")).join("dnsforward-oracle");
        let built = Command::new("go")
            .args(["build", "-o"])
            .arg(&binary)
            .arg("./rust/oracle/runtime")
            .current_dir(root())
            .status()
            .expect("run go");
        assert!(built.success(), "building the oracle");
        let mut child = Command::new(binary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .current_dir(root())
            .spawn()
            .expect("start the oracle");
        let output = BufReader::new(child.stdout.take().expect("stdout"));
        Self { child, output }
    }

    fn run(&mut self, case: &Value) -> Value {
        let input = self.child.stdin.as_mut().expect("stdin");
        writeln!(input, "{case}").expect("write");
        let mut line = String::new();
        self.output.read_line(&mut line).expect("read");
        let mut reply: Value = serde_json::from_str(&line).expect("oracle reply");
        assert!(reply["err"].is_null(), "oracle: {reply} for {case}");
        reply["ok"].take()
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn env_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[tokio::test(flavor = "multi_thread")]
async fn random_cases_match_go() {
    let seconds = env_number("AGH_FUZZ_SECS", 10);
    let seed = env_number("AGH_FUZZ_SEED", 2_026_122_701);
    let mut rng = Rng(seed);
    let mut oracle = Oracle::start();
    let start = Instant::now();
    let (mut cases, mut queries) = (0_usize, 0_usize);
    // Re-runs from a failing case without comparing the ones before it.
    let skip = env_number("AGH_FUZZ_SKIP", 0);
    for _ in 0..skip {
        random_case(&mut rng);
        cases += 1;
    }
    while start.elapsed().as_secs() < seconds {
        let case = random_case(&mut rng);
        let go = oracle.run(&case);
        let diffs = compare(&case, &go).await;
        cases += 1;
        if !diffs.is_empty() {
            let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("dnsforward-failed.json");
            std::fs::write(path, case.to_string()).expect("write the case");
        }
        queries += case["dnsforward"]["queries"].as_array().map_or(0, Vec::len);
        assert!(
            diffs.is_empty(),
            "seed {seed}, case {cases}: {} differences\n{}\ncase: {case}",
            diffs.len(),
            diffs.join("\n")
        );
    }
    println!("{cases} random cases, {queries} queries, seed {seed}, {seconds} s: 0 differences");
}
