//! Ported tests of `internal/dnsforward` and the cases the pipeline must cover
//! beyond the fixed oracle scripts.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agh_base::netip::{Addr, Prefix};
use agh_dnsforward::*;
use agh_dnsmsg::{
    Msg, RCODE_NAME_ERROR, RCODE_NOT_IMPLEMENTED, RCODE_SERVER_FAILURE, RData, SvcbParam, TYPE_A,
    TYPE_AAAA, TYPE_ANY, TYPE_CNAME, TYPE_HTTPS, TYPE_NS, TYPE_PTR, TYPE_SVCB,
};
use agh_dnsproxy::{
    Config as ProxyConfig, ConnectionInfo, CustomUpstreamConfig, PlainUpstream, Protocol, Proxy,
    Routes, Upstream,
};
use serde_json::{Value, json};
use support::*;

const UDP: Protocol = Protocol::Udp;
const LOCAL: &str = "127.0.0.1:1234";
const RCODE_OK: u16 = 0;
const REFUSED: u16 = 5;

fn query(name: &str, qtype: u16) -> Msg {
    let mut message = Msg::default();
    message.set_question(
        format!("{}.", name.trim_end_matches('.')).into_bytes(),
        qtype,
    );
    message.id = 42;
    message
}

fn filtering(mode: &str, rules: &[&str]) -> Value {
    json!({
        "protection_enabled": true, "filtering_enabled": true, "blocking_mode": mode,
        "blocking_ipv4": "198.51.100.123", "blocking_ipv6": "2001:db8::123",
        "user_rules": rules,
    })
}

async fn world(
    config: Config,
    filter: &Value,
    records: Value,
    edit: impl FnOnce(&mut Parts),
) -> World {
    let filter = Arc::new(FakeFilter::new(filter, &Value::Null));
    world_with(config, stub(records).await, filter, edit)
}

async fn plain(rules: &[&str], records: Value) -> World {
    world(
        Config::default(),
        &filtering("default", rules),
        records,
        |_| {},
    )
    .await
}

async fn ask(w: &World, name: &str, qtype: u16) -> Msg {
    w.proxy
        .handle(request(query(name, qtype), UDP, LOCAL))
        .await
        .expect("response")
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> RData {
    RData::A(Some(Ipv4Addr::new(a, b, c, d)))
}

fn v6(s: &str) -> RData {
    RData::Aaaa(Some(s.parse().unwrap()))
}

fn data(resp: &Msg) -> Vec<RData> {
    resp.answer.iter().map(|r| r.data.clone()).collect()
}

#[tokio::test]
async fn blocking_modes_answer_as_go_does() {
    let cases = [
        ("default", RCODE_OK, Some((v4(0, 0, 0, 0), v6("::")))),
        ("null_ip", RCODE_OK, Some((v4(0, 0, 0, 0), v6("::")))),
        (
            "custom_ip",
            RCODE_OK,
            Some((v4(198, 51, 100, 123), v6("2001:db8::123"))),
        ),
        ("nxdomain", RCODE_NAME_ERROR, None),
        ("refused", REFUSED, None),
    ];
    for (mode, rcode, want) in cases {
        let w = world(
            Config::default(),
            &filtering(mode, &["||blocked.example^"]),
            json!([]),
            |_| {},
        )
        .await;
        for (qtype, pick) in [(TYPE_A, 0), (TYPE_AAAA, 1)] {
            let resp = ask(&w, "blocked.example", qtype).await;
            assert_eq!(resp.rcode, rcode, "{mode}");
            let want: Vec<_> = want
                .iter()
                .map(|(a, b)| if pick == 0 { a.clone() } else { b.clone() })
                .collect();
            assert_eq!(data(&resp), want, "{mode}");
        }
    }
}

#[test]
fn custom_ip_mode_needs_both_addresses() {
    let filter = Arc::new(FakeFilter::new(
        &json!({"blocking_mode": "custom_ip", "blocking_ipv6": "2001:db8::1"}),
        &Value::Null,
    ));
    let parts = Parts {
        filtering: filter,
        dhcp: Arc::new(FakeDhcp::default()),
        clients: None,
        query_log: None,
        stats: None,
        ipset: None,
        addr_processor: None,
    };
    let err = Server::new(Config::default(), parts).err().unwrap();
    assert_eq!(
        err,
        "checking blocking mode: blocking_ipv4 must be valid ipv4 on custom_ip blocking_mode"
    );
}

#[tokio::test]
async fn response_filtering_checks_cname_and_addresses() {
    let w = plain(
        &["||blocked.example^", "1.2.3.4", "2001:db8::77"],
        json!([
            {"host": "alias.example", "cname": "blocked.example"},
            {"host": "four.example", "a": ["1.2.3.4"]},
            {"host": "six.example", "aaaa": ["2001:db8::77"]},
            {"host": "safe.example", "a": ["192.0.2.1"]},
        ]),
    )
    .await;

    for (name, qtype, want) in [
        ("alias.example", TYPE_A, v4(0, 0, 0, 0)),
        ("four.example", TYPE_A, v4(0, 0, 0, 0)),
        ("six.example", TYPE_AAAA, v6("::")),
    ] {
        let resp = ask(&w, name, qtype).await;
        assert_eq!(data(&resp), [want], "{name}");
        assert_eq!(resp.answer[0].name, format!("{name}.").into_bytes());
    }

    let entries = w.log.entries.lock().unwrap().clone();
    assert!(entries.iter().all(|e| e["OrigAnswer"].is_string()));
    assert!(entries.iter().all(|e| e["Result"]["IsFiltered"] == true));

    let resp = ask(&w, "safe.example", TYPE_A).await;
    assert_eq!(data(&resp), [v4(192, 0, 2, 1)]);
    let last = w.log.entries.lock().unwrap().last().cloned().unwrap();
    assert!(last.get("OrigAnswer").is_none());
    assert_eq!(last["Result"], json!({}));
}

#[tokio::test]
async fn https_hints_are_filtered_and_ipv6_hints_dropped_without_aaaa() {
    let records = json!([
        {"host": "hint.example", "https": {"ipv4hint": ["1.2.3.4"], "ipv6hint": []}},
        {"host": "ok.example", "https": {"ipv4hint": ["192.0.2.1"], "ipv6hint": ["2001:db8::1"]}},
    ]);
    let config = Config {
        aaaa_disabled: true,
        ..Config::default()
    };
    let w = world(config, &filtering("default", &["1.2.3.4"]), records, |_| {}).await;

    let resp = ask(&w, "hint.example", TYPE_HTTPS).await;
    assert!(resp.answer.is_empty());
    assert_eq!(
        w.log.reasons.lock().unwrap()[0].0,
        Reason::FilteredBlockList
    );

    let resp = ask(&w, "ok.example", TYPE_HTTPS).await;
    let RData::Svcb(svcb) = &resp.answer[0].data else {
        panic!("no HTTPS answer");
    };
    assert_eq!(
        svcb.value,
        [SvcbParam::Ipv4Hint(vec![Ipv4Addr::new(192, 0, 2, 1)])]
    );
}

#[tokio::test]
async fn special_names_and_types_are_answered_locally() {
    let config = Config {
        refuse_any: true,
        ..Config::default()
    };
    let w = world(config, &filtering("default", &[]), json!([]), |_| {}).await;

    for qtype in [TYPE_A, TYPE_AAAA] {
        let resp = ask(&w, "use-application-dns.net", qtype).await;
        assert_eq!(resp.rcode, RCODE_NAME_ERROR);
        assert_eq!(resp.ns.len(), 1);
    }
    let resp = ask(&w, "healthcheck.adguardhome.test", TYPE_A).await;
    assert_eq!((resp.rcode, resp.answer.len()), (RCODE_OK, 0));
    let resp = ask(&w, "any.example", TYPE_ANY).await;
    assert_eq!(resp.rcode, RCODE_NOT_IMPLEMENTED);

    // None of these reach the query log.
    assert!(w.log.entries.lock().unwrap().is_empty());
    assert!(w.stats.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn ddr_lists_the_encrypted_listeners() {
    for (cert_has_ip_addrs, want) in [(false, vec![443, 854]), (true, vec![443, 853, 854])] {
        let config = Config {
            handle_ddr: true,
            server_name: ServerName {
                name: "dns.example".into(),
                strict: false,
            },
            https_ports: vec![443],
            tls_ports: vec![853],
            quic_ports: vec![854],
            cert_has_ip_addrs,
            ..Config::default()
        };
        let w = world(config, &filtering("default", &[]), json!([]), |_| {}).await;
        let resp = ask(&w, "_dns.resolver.arpa", TYPE_SVCB).await;
        let ports: Vec<u16> = resp
            .answer
            .iter()
            .map(|r| {
                let RData::Svcb(svcb) = &r.data else {
                    panic!("not SVCB");
                };
                assert_eq!(svcb.target, b"dns.example.");
                svcb.value
                    .iter()
                    .find_map(|p| match p {
                        SvcbParam::Port(p) => Some(*p),
                        _ => None,
                    })
                    .unwrap()
            })
            .collect();
        assert_eq!(ports, want);

        let other = ask(&w, "_dns.resolver.arpa", TYPE_A).await;
        assert_eq!((other.rcode, other.answer.len()), (RCODE_OK, 0));
    }
}

#[tokio::test]
async fn dhcp_names_and_addresses_are_answered_for_private_clients() {
    let lease = || FakeDhcp(vec![("192.168.1.2".parse().unwrap(), "laptop".into())]);
    let w = world(
        Config::default(),
        &filtering("default", &[]),
        json!([]),
        |p| {
            p.dhcp = Arc::new(lease());
        },
    )
    .await;

    let resp = ask(&w, "laptop.lan", TYPE_A).await;
    assert_eq!(data(&resp), [v4(192, 168, 1, 2)]);
    let resp = ask(&w, "laptop.lan", TYPE_AAAA).await;
    assert!(resp.answer.is_empty());
    let resp = ask(&w, "2.1.168.192.in-addr.arpa", TYPE_PTR).await;
    assert_eq!(data(&resp), [RData::Ptr(b"laptop.lan.".to_vec())]);
    let resp = ask(&w, "missing.lan", TYPE_A).await;
    assert_eq!(resp.rcode, RCODE_NAME_ERROR);

    let public = w
        .proxy
        .handle(request(query("laptop.lan", TYPE_A), UDP, "8.8.4.4:5"))
        .await
        .unwrap();
    assert_eq!(public.rcode, RCODE_NAME_ERROR);
    // Neither the unknown name nor the public client's request is logged.
    assert_eq!(w.log.entries.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn private_reverse_requests_of_public_clients_are_refused() {
    let w = plain(&[], json!([])).await;
    let resp = w
        .proxy
        .handle(request(
            query("2.1.168.192.in-addr.arpa", TYPE_PTR),
            UDP,
            "8.8.4.4:5",
        ))
        .await
        .unwrap();
    assert_eq!(resp.rcode, RCODE_NAME_ERROR);
}

#[tokio::test]
async fn hosts_file_rules_and_dnsrewrite_answer_without_upstream() {
    let mut filter = filtering(
        "default",
        &[
            "||rewrite.example^$dnsrewrite=NOERROR;A;192.0.2.77",
            "||code.example^$dnsrewrite=REFUSED",
        ],
    );
    filter["etc_hosts"] = json!("192.0.2.44 hosts.example\n");
    let w = world(Config::default(), &filter, json!([]), |_| {}).await;

    let resp = ask(&w, "hosts.example", TYPE_A).await;
    assert_eq!(data(&resp), [v4(192, 0, 2, 44)]);
    let resp = ask(&w, "44.2.0.192.in-addr.arpa", TYPE_PTR).await;
    assert_eq!(data(&resp), [RData::Ptr(b"hosts.example.".to_vec())]);
    let resp = ask(&w, "rewrite.example", TYPE_A).await;
    assert_eq!(data(&resp), [v4(192, 0, 2, 77)]);
    let resp = ask(&w, "code.example", TYPE_A).await;
    assert_eq!(resp.rcode, REFUSED);
}

#[tokio::test]
async fn client_rules_match_names_and_tags() {
    let filter = Arc::new(FakeFilter::new(
        &filtering(
            "default",
            &[
                "||named.example^$client=kids",
                "||tagged.example^$ctag=device_pc",
            ],
        ),
        &json!([{"name": "kids", "ids": ["127.0.0.2"], "tags": ["device_pc"]}]),
    ));
    let records = json!([
        {"host": "named.example", "a": ["192.0.2.1"]},
        {"host": "tagged.example", "a": ["192.0.2.1"]},
    ]);
    let w = world_with(Config::default(), stub(records).await, filter, |_| {});

    for name in ["named.example", "tagged.example"] {
        for (peer, want) in [
            ("127.0.0.2:1", v4(0, 0, 0, 0)),
            ("127.0.0.3:1", v4(192, 0, 2, 1)),
        ] {
            let resp = w
                .proxy
                .handle(request(query(name, TYPE_A), UDP, peer))
                .await
                .unwrap();
            assert_eq!(data(&resp), [want], "{name} {peer}");
        }
    }
}

#[tokio::test]
async fn safe_search_and_block_hosts_resolve_their_replacements() {
    let mut filter = filtering("default", &[]);
    filter["safe_browsing_enabled"] = json!(true);
    filter["parental_enabled"] = json!(true);
    filter["sb_blocked"] = json!(["bad.example"]);
    filter["parental_blocked"] = json!(["adult.example"]);
    let mut fake = FakeFilter::new(&filter, &Value::Null);
    fake.add_safe_search("search.example", None, "safe.example");
    fake.safe_browsing_host = "block.example".into();
    let records = json!([
        {"host": "safe.example", "a": ["192.0.2.10"]},
        {"host": "block.example", "a": ["192.0.2.11"]},
    ]);
    let w = world_with(
        Config::default(),
        stub(records).await,
        Arc::new(fake),
        |_| {},
    );

    let resp = ask(&w, "search.example", TYPE_A).await;
    assert_eq!(resp.question[0].name, b"search.example.");
    assert_eq!(resp.answer[0].rtype, TYPE_CNAME);
    assert_eq!(resp.answer[0].data, RData::Cname(b"safe.example.".to_vec()));
    assert_eq!(resp.answer[1].data, v4(192, 0, 2, 10));

    let resp = ask(&w, "bad.example", TYPE_A).await;
    assert_eq!(data(&resp), [v4(192, 0, 2, 11)]);
    assert_eq!(resp.answer[0].name, b"bad.example.");

    let resp = ask(&w, "adult.example", TYPE_A).await;
    assert_eq!(data(&resp), [v4(192, 0, 2, 201)]);

    let counted: Vec<_> = w.stats.0.lock().unwrap().iter().map(|e| e.result).collect();
    assert_eq!(
        counted,
        [
            StatsResult::SafeSearch,
            StatsResult::SafeBrowsing,
            StatsResult::Parental
        ]
    );
}

#[tokio::test]
async fn paused_protection_lets_requests_through_until_it_ends() {
    let filter = Arc::new(FakeFilter::new(
        &filtering("default", &["||blocked.example^"]),
        &Value::Null,
    ));
    let records = json!([{"host": "blocked.example", "a": ["192.0.2.1"]}]);
    let w = world_with(
        Config::default(),
        stub(records).await,
        filter.clone(),
        |_| {},
    );
    let set = |until| *filter.protection.lock().unwrap() = (false, Some(until));

    set(SystemTime::now() + Duration::from_secs(3600));
    let resp = ask(&w, "blocked.example", TYPE_A).await;
    assert_eq!(data(&resp), [v4(192, 0, 2, 1)]);

    set(SystemTime::now() - Duration::from_secs(1));
    let resp = ask(&w, "blocked.example", TYPE_A).await;
    assert_eq!(data(&resp), [v4(0, 0, 0, 0)]);
    assert_eq!(*filter.protection.lock().unwrap(), (true, None));
}

#[tokio::test]
async fn failures_answer_servfail_and_skip_later_stages() {
    let w = plain(&[], json!([{"host": "drop.example", "drop": true}])).await;
    for name in ["drop.example", "broken.filter.test"] {
        let outcome = w
            .server
            .serve(
                &w.proxy,
                w.server.query(
                    &request(query(name, TYPE_A), UDP, LOCAL),
                    Transport::default(),
                ),
            )
            .await;
        assert!(outcome.error.is_some(), "{name}");
        if let Some(resp) = outcome.response {
            assert_eq!(resp.rcode, RCODE_SERVER_FAILURE);
        } else {
            assert_eq!(name, "broken.filter.test");
        }
    }
    assert!(w.log.entries.lock().unwrap().is_empty());
}

#[tokio::test]
async fn ipset_gets_upstream_addresses_and_its_errors_are_ignored() {
    for fail in [false, true] {
        let ipset = Arc::new(FakeIpset(Default::default(), fail));
        let records = json!([{"host": "set.example", "a": ["192.0.2.1"], "aaaa": ["2001:db8::1"]}]);
        let w = world(
            Config::default(),
            &filtering("default", &[]),
            records,
            |p| {
                p.ipset = Some(ipset.clone());
            },
        )
        .await;
        let resp = ask(&w, "Set.Example", TYPE_A).await;
        assert_eq!(data(&resp), [v4(192, 0, 2, 1)]);
        ask(&w, "set.example", TYPE_AAAA).await;
        assert_eq!(
            *ipset.0.lock().unwrap(),
            [
                (
                    b"set.example".to_vec(),
                    vec![Ipv4Addr::new(192, 0, 2, 1)],
                    vec![]
                ),
                (
                    b"set.example".to_vec(),
                    vec![],
                    vec!["2001:db8::1".parse().unwrap()]
                ),
            ]
        );
    }
}

#[tokio::test]
async fn anonymized_addresses_reach_log_and_stats() {
    let w = plain(&[], json!([{"host": "a.example", "a": ["192.0.2.1"]}])).await;
    w.server.set_anonymize_client_ip(true);
    w.proxy
        .handle(request(
            query("A.Example", TYPE_A),
            Protocol::Tcp,
            "192.168.7.9:5",
        ))
        .await
        .unwrap();
    let entry = w.log.entries.lock().unwrap()[0].clone();
    assert_eq!(
        (&entry["IP"], &entry["QH"]),
        (&json!("192.168.0.0"), &json!("a.example"))
    );
    let stats = w.stats.0.lock().unwrap();
    assert_eq!(
        (stats[0].client.as_str(), stats[0].domain.as_slice()),
        ("192.168.0.0", &b"a.example"[..])
    );
}

struct OneClient(Arc<CustomUpstreamConfig>);

impl Clients for OneClient {
    fn custom_upstream(&self, _: &str, ip: IpAddr) -> Option<CustomUpstream> {
        (ip == IpAddr::from([127, 0, 0, 2])).then(|| CustomUpstream {
            config: self.0.clone(),
            cache_enabled: false,
        })
    }
}

#[tokio::test]
async fn clients_with_their_own_upstreams_use_them() {
    let own = stub(json!([{"host": "a.example", "a": ["192.0.2.99"]}])).await;
    let upstream: Arc<dyn Upstream> = Arc::new(PlainUpstream::udp(own, Duration::from_secs(2)));
    let (routes, errors) = Routes::parse(&["own"], |_| Ok(upstream.clone()));
    assert!(errors.is_empty());
    let clients = OneClient(Arc::new(CustomUpstreamConfig::new(routes, false, 0)));
    let records = json!([{"host": "a.example", "a": ["192.0.2.1"]}]);
    let w = world(
        Config::default(),
        &filtering("default", &[]),
        records,
        |p| {
            p.clients = Some(Arc::new(clients));
        },
    )
    .await;

    for (peer, want) in [
        ("127.0.0.2:1", v4(192, 0, 2, 99)),
        (LOCAL, v4(192, 0, 2, 1)),
    ] {
        let resp = w
            .proxy
            .handle(request(query("a.example", TYPE_A), UDP, peer))
            .await
            .unwrap();
        assert_eq!(data(&resp), [want]);
    }
}

#[tokio::test]
async fn exchange_resolves_the_name_of_an_address() {
    let records = json!([{"host": "4.4.8.8.in-addr.arpa", "ptr": "dns.example"}]);
    let w = world(
        Config::default(),
        &filtering("default", &[]),
        records,
        |_| {},
    )
    .await;
    let (name, ttl) = w
        .server
        .exchange(&w.proxy, IpAddr::from([8, 8, 4, 4]))
        .await
        .unwrap();
    assert_eq!(
        (name.as_str(), ttl),
        ("dns.example", Duration::from_secs(60))
    );

    // Private addresses need the private resolvers to be on.
    let (name, _) = w
        .server
        .exchange(&w.proxy, IpAddr::from([192, 168, 1, 2]))
        .await
        .unwrap();
    assert_eq!(name, "");
}

fn access(allowed: &[&str], blocked: &[&str], hosts: &[&str]) -> Access {
    let own = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    Access::new(&own(allowed), &own(blocked), &own(hosts)).unwrap()
}

/// `TestIsBlockedClientID`.
#[test]
fn blocked_client_ids_ignore_case() {
    let (id, upper) = ("client-1", "CLIENT-1");
    assert!(access(&[], &[id], &[]).is_blocked_client_id(id));
    assert!(access(&[], &[id], &[]).is_blocked_client_id(upper));
    assert!(access(&[], &[upper], &[]).is_blocked_client_id(id));
    assert!(!access(&[id], &[], &[]).is_blocked_client_id(upper));
    assert!(!access(&[upper], &[], &[]).is_blocked_client_id(id));
}

/// `TestIsBlockedHost`.
#[test]
fn blocked_hosts_follow_the_rules() {
    let a = access(
        &[],
        &[],
        &[
            "host1",
            "*.host.com",
            "||host3.com^",
            "||*^$dnstype=HTTPS",
            "|.^",
        ],
    );
    for (host, qtype, want) in [
        ("host1", TYPE_A, true),
        ("host2", TYPE_A, false),
        ("asdf.host.com", TYPE_A, true),
        ("qwer.asdf.host.com", TYPE_A, true),
        ("host.com", TYPE_A, false),
        ("asdf.zhost.com", TYPE_A, false),
        ("host3.com", TYPE_A, true),
        ("asdf.host3.com", TYPE_A, true),
        (".host3.com", TYPE_A, false),
        ("site-with-https-record.example", TYPE_HTTPS, true),
        ("site-with-https-record.example", TYPE_A, false),
        (".", TYPE_NS, true),
    ] {
        assert_eq!(a.is_blocked_host(host.as_bytes(), qtype), want, "{host}");
    }
}

/// `TestIsBlockedIP`.
#[test]
fn blocked_addresses_report_their_rule() {
    let clients = ["1.2.3.4", "5.6.7.8/24"];
    let (allow, block) = (access(&clients, &[], &[]), access(&[], &clients, &[]));
    for (ip, rule, blocked) in [
        ("1.2.3.4", "1.2.3.4", true),
        ("5.6.7.100", "5.6.7.8/24", true),
        ("9.2.3.4", "", false),
        ("9.6.7.100", "", false),
    ] {
        let ip = Addr::try_parse(ip).unwrap();
        assert_eq!(allow.is_blocked_ip(&ip), (!blocked, rule.to_owned()));
        assert_eq!(block.is_blocked_ip(&ip), (blocked, rule.to_owned()));
    }
}

#[test]
fn access_lists_are_validated_with_go_texts() {
    let own = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        validate_access_lists(&own(&["a", "A"]), &[], &[]).unwrap_err(),
        "validating allowed clients: duplicated values: [A]"
    );
    assert_eq!(
        validate_access_lists(&own(&["a"]), &own(&["A"]), &[]).unwrap_err(),
        "items in allowed and disallowed clients intersect: [a]"
    );
    assert_eq!(
        Access::new(&own(&["!"]), &[], &[]).err().unwrap(),
        "adding allowed: value \"!\" at index 0: bad ip, cidr, or clientid"
    );
}

/// `TestServer_clientIDFromDNSContext`, with QUIC, which Go skips.
#[test]
fn client_id_comes_from_the_server_name() {
    let long = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789";
    let long_sni = format!("{long}.example.com");
    let too_long = format!(
        "clientid check: invalid clientid \"{long}\": hostname label is too long: got 72, max 63"
    );
    let mismatch = |name: &str| {
        format!(
            "clientid check: client server name \"{name}\" doesn't match host server name \
             \"example.com\""
        )
    };
    let cases: Vec<(&str, &str, bool, Result<&str, String>)> = vec![
        ("example.com", "example.com", true, Ok("")),
        ("example.com", "", true, Err(mismatch(""))),
        ("example.com", "", false, Ok("")),
        ("example.com", "cli.example.com", true, Ok("cli")),
        (
            "example.com",
            "cli.example.net",
            true,
            Err(mismatch("cli.example.net")),
        ),
        (
            "example.com",
            "!!!.example.com",
            true,
            Err("clientid check: invalid clientid \"!!!\": bad hostname label rune '!'".into()),
        ),
        ("example.com", &long_sni, true, Err(too_long)),
        (
            "example.com",
            "cli.myexample.com",
            true,
            Err(mismatch("cli.myexample.com")),
        ),
        (
            "example.com",
            "InSeNsItIvE.example.com",
            true,
            Ok("insensitive"),
        ),
    ];
    for (conf, sni, strict, want) in cases {
        let server = ServerName {
            name: conf.into(),
            strict,
        };
        let want = want.map(str::to_owned);
        for protocol in [Protocol::Tls, Protocol::Quic] {
            let transport = Transport {
                tls_server_name: Some(sni.into()),
                ..Transport::default()
            };
            assert_eq!(client_id(&server, protocol, &transport), want, "{sni}");
        }
        assert_eq!(
            client_id(&server, UDP, &Transport::default()),
            Ok(String::new())
        );
    }
}

/// `TestClientIDFromDNSContextHTTPS` and the DoH cases of the test above.
#[test]
fn client_id_of_https_prefers_the_path() {
    let server = ServerName {
        name: "example.com".into(),
        strict: true,
    };
    let get = |path: Option<&str>, tls: Option<&str>, host: &str| {
        let transport = Transport {
            tls_server_name: tls.map(str::to_owned),
            http_host: host.into(),
            path_client_id: path.map(str::to_owned),
        };
        client_id(&server, Protocol::Https, &transport)
    };
    let ok = |id: &str| Ok(id.to_owned());
    assert_eq!(get(None, Some("example.com"), ""), ok(""));
    assert_eq!(get(Some("cli"), Some("example.com"), ""), ok("cli"));
    assert_eq!(
        get(Some("InSeNsItIvE"), Some("example.com"), ""),
        ok("insensitive")
    );
    assert_eq!(
        get(Some("!!!"), Some("example.com"), ""),
        Err("checking url: clientid check: invalid clientid \"!!!\": \
             bad hostname label rune '!'"
            .into())
    );
    assert_eq!(
        get(Some("right"), Some("wrong.example.com"), ""),
        ok("right")
    );
    assert_eq!(
        get(None, Some("cli.example.com"), "cli.example.com"),
        ok("cli")
    );
    assert_eq!(get(None, None, "cli.example.com"), ok("cli"));
    assert_eq!(get(None, None, "example.com"), ok(""));
}

/// `TestClientIDFromDNSContextHTTPS/clientid_slash`, where Go's manually
/// configured `GET /dns-query/{ClientID}/` route yields the segment `cli`.
#[test]
fn client_id_transport_extracts_a_path_segment_before_trailing_slash() {
    let transport = Transport::from_matched_route(
        Some("example.com".into()),
        "example.com".into(),
        "/dns-query/cli/",
        "/dns-query/{ClientID}/",
    );
    assert_eq!(transport.path_client_id.as_deref(), Some("cli"));
    assert_eq!(
        client_id(
            &ServerName {
                name: "example.com".into(),
                strict: true,
            },
            Protocol::Https,
            &transport,
        ),
        Ok("cli".into())
    );
}

#[test]
fn default_route_does_not_capture_a_trailing_slash_client_id() {
    let transport = Transport::from_connection(
        Some("example.com".into()),
        "example.com".into(),
        "/dns-query/cli/",
    );
    assert_eq!(transport.path_client_id, None);
}

#[test]
fn default_route_does_not_capture_a_multi_segment_client_id() {
    let transport = Transport::from_connection(
        Some("example.com".into()),
        "example.com".into(),
        "/dns-query/kid/extra",
    );
    assert_eq!(transport.path_client_id, None);
}

#[test]
fn explicit_slash_route_captures_client_id_from_subpath() {
    let transport = Transport::from_matched_route(
        Some("example.com".into()),
        "example.com".into(),
        "/dns-query/kid/extra",
        "/dns-query/{ClientID}/",
    );
    assert_eq!(transport.path_client_id.as_deref(), Some("kid"));
}

#[test]
fn explicit_slash_route_with_custom_suffix_captures_client_id_from_subpath() {
    let transport = Transport::from_matched_route(
        Some("example.com".into()),
        "example.com".into(),
        "/dns-query/kid/edit/extra",
        "/dns-query/{ClientID}/edit/",
    );
    assert_eq!(transport.path_client_id.as_deref(), Some("kid"));
}

/// An upstream that never answers, and one that does.
async fn with_fallback(records: Value, config: Config) -> World {
    let main = stub(json!([{"host": "a.example", "drop": true}])).await;
    let udp = |addr| -> Arc<dyn Upstream> {
        Arc::new(PlainUpstream::udp(addr, Duration::from_millis(200)))
    };
    let fallback = udp(stub(records).await);
    let config = Config {
        fallbacks: vec![fallback.address().to_owned()],
        ..config
    };
    let filter = Arc::new(FakeFilter::new(&filtering("default", &[]), &Value::Null));
    let mut w = world_with(config, main, filter, |_| {});
    w.proxy = Arc::new(
        Proxy::new(ProxyConfig {
            upstreams: vec![udp(main)],
            fallbacks: vec![fallback],
            handler: Some(w.server.clone()),
            ..ProxyConfig::default()
        })
        .unwrap(),
    );
    w
}

fn bogus() -> Vec<Prefix> {
    ["192.0.2.66/32", "64:ff9b::/96"]
        .map(|p| Prefix::parse(p).unwrap())
        .to_vec()
}

#[tokio::test]
async fn bogus_nxdomain_spares_fallback_answers() {
    let config = Config {
        bogus_nxdomain: bogus(),
        ..Config::default()
    };
    let records = json!([{"host": "a.example", "a": ["192.0.2.66"]}]);
    let w = with_fallback(records.clone(), config.clone()).await;
    let resp = ask(&w, "a.example", TYPE_A).await;
    assert_eq!(data(&resp), [v4(192, 0, 2, 66)]);

    // The same answer of a main upstream is bogus.
    let w = world(config, &filtering("default", &[]), records, |_| {}).await;
    let resp = ask(&w, "a.example", TYPE_A).await;
    assert_eq!(resp.rcode, RCODE_NAME_ERROR);
}

#[tokio::test]
async fn bogus_nxdomain_spares_dns64_answers() {
    let config = Config {
        bogus_nxdomain: bogus(),
        use_dns64: true,
        ..Config::default()
    };
    let records = json!([{"host": "a.example", "a": ["192.0.2.1"]}]);
    let w = world(config, &filtering("default", &[]), records, |_| {}).await;
    let resp = ask(&w, "a.example", TYPE_AAAA).await;
    assert_eq!(data(&resp), [v6("64:ff9b::c000:201")]);
}

/// Over an encrypted listener the ClientID comes from the connection.
#[tokio::test]
async fn connections_carry_the_client_id() {
    let config = Config {
        server_name: ServerName {
            name: "dns.example".into(),
            strict: true,
        },
        disallowed_clients: vec!["kid".into()],
        ..Config::default()
    };
    let records = json!([{"host": "a.example", "a": ["192.0.2.1"]}]);
    let w = world(config, &filtering("default", &[]), records, |_| {}).await;
    let from = |sni: Option<&str>, host: &str, path: &str| ConnectionInfo {
        tls_server_name: sni.map(str::to_owned),
        http_host: host.into(),
        http_path: path.into(),
    };
    for (protocol, connection, want) in [
        (Protocol::Tls, from(Some("dns.example"), "", ""), RCODE_OK),
        (
            Protocol::Tls,
            from(Some("kid.dns.example"), "", ""),
            REFUSED,
        ),
        (
            Protocol::Quic,
            from(Some("KID.dns.example"), "", ""),
            REFUSED,
        ),
        (
            Protocol::Https,
            from(Some("dns.example"), "", "/dns-query/k%69d"),
            REFUSED,
        ),
        (
            Protocol::Https,
            from(None, "dns.example", "/dns-query"),
            RCODE_OK,
        ),
    ] {
        let mut req = request(query("a.example", TYPE_A), protocol, LOCAL);
        req.connection = connection;
        let resp = w.proxy.handle(req).await.unwrap();
        assert_eq!(resp.rcode, want, "{protocol:?}");
    }
}

#[test]
fn doh_paths_give_the_client_id_of_their_route() {
    let id = |path| Transport::from_connection(None, String::new(), path).path_client_id;
    for path in ["/dns-query", "/dns-query/", "/dns-query/a/b", "/other/a"] {
        assert_eq!(id(path), None, "{path}");
    }
    assert_eq!(id("/dns-query/cli"), Some("cli".into()));
    assert_eq!(id("/dns-query/%63li"), Some("cli".into()));
    assert_eq!(id("/dns-query/%zz"), Some("%zz".into()));
}
