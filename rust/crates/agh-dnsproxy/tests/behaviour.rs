#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agh_base::netutil::is_locally_served;
use agh_dnsmsg::{Msg, RData, Record, TYPE_A, TYPE_DS, TYPE_TXT};
use agh_dnsproxy::{
    Config, ConnectionInfo, CustomUpstreamConfig, Error, Exchange, OptimisticCache, PlainUpstream,
    Protocol, Proxy, Request, Routes, Upstream, UpstreamMode,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::{sleep, timeout};

const LOOPBACK: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const BLACKHOLE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
const TEST_IP: Ipv4Addr = Ipv4Addr::LOCALHOST;

struct Scripted {
    addr: String,
    ip: Option<Ipv4Addr>,
    delay: Duration,
    count: AtomicUsize,
}

impl Scripted {
    fn new(addr: &str, ip: Option<Ipv4Addr>, millis: u64) -> Arc<Self> {
        Arc::new(Self {
            addr: addr.into(),
            ip,
            delay: Duration::from_millis(millis),
            count: AtomicUsize::new(0),
        })
    }

    fn count(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }
}

impl Upstream for Scripted {
    fn address(&self) -> &str {
        &self.addr
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(async move {
            self.count.fetch_add(1, Ordering::Relaxed);
            sleep(self.delay).await;
            let ip = self
                .ip
                .ok_or_else(|| Error::new("configured test upstream failure"))?;
            Ok(answer(request, ip))
        })
    }
}

fn request(id: u16, name: &[u8], qtype: u16) -> Request {
    let mut message = Msg::default();
    message.set_question(name.into(), qtype).id = id;
    Request {
        connection: ConnectionInfo::default(),
        message,
        protocol: Protocol::Udp,
        peer: LOOPBACK,
        local: LOOPBACK,
        custom_upstream: None,
    }
}

fn answer(req: &Msg, ip: Ipv4Addr) -> Msg {
    let mut reply = Msg::default();
    reply.set_reply(req);
    reply.answer.push(Record::new(
        req.question[0].name.clone(),
        TYPE_A,
        1,
        RData::A(Some(ip)),
    ));
    reply
}

#[tokio::test]
async fn uses_parallel_winner_and_fallback() {
    let slow = Scripted::new("slow", Some(BLACKHOLE), 100);
    let fast = Scripted::new("fast", Some(TEST_IP), 5);
    let error = Scripted::new("error", None, 0);
    let p = Arc::new(
        Proxy::new(Config {
            upstreams: vec![slow.clone(), fast.clone()],
            mode: UpstreamMode::Parallel,
            ..Config::default()
        })
        .unwrap(),
    );
    let response = p.resolve(request(100, b"example.test.", TYPE_A)).await;
    assert_eq!(response.upstream.unwrap().address(), "fast");
    assert_eq!(slow.count(), 1);
    assert_eq!(fast.count(), 1);

    let p = Arc::new(
        Proxy::new(Config {
            upstreams: vec![error.clone()],
            fallbacks: vec![fast.clone()],
            ..Config::default()
        })
        .unwrap(),
    );
    let response = p.resolve(request(101, b"example.test.", TYPE_A)).await;
    assert_eq!(response.upstream.unwrap().address(), "fast");
    assert_eq!(response.message.id, 101);
    assert_eq!(error.count(), 1);
    assert_eq!(fast.count(), 2);
}

#[tokio::test]
async fn custom_upstream_overrides_global_routes_and_has_its_own_cache() {
    let global = Scripted::new("global", Some(BLACKHOLE), 0);
    let custom = Scripted::new("custom", Some(TEST_IP), 0);
    let (routes, errors) = Routes::parse(&["custom"], |_| Ok(custom.clone()));
    assert!(errors.is_empty());
    let custom_config = Arc::new(CustomUpstreamConfig::new(routes, true, 0));
    let proxy = Arc::new(
        Proxy::new(Config {
            upstreams: vec![global.clone()],
            cache_size: 65536,
            ..Config::default()
        })
        .unwrap(),
    );

    let mut req = request(104, b"custom.test.", TYPE_A);
    req.custom_upstream = Some(custom_config.clone());
    let first = proxy.resolve(req).await;
    assert_eq!(first.upstream.unwrap().address(), "custom");
    assert!(!first.cached);

    let mut req = request(105, b"custom.test.", TYPE_A);
    req.custom_upstream = Some(custom_config.clone());
    let second = proxy.resolve(req).await;
    assert!(second.cached);
    assert_eq!(custom.count(), 1);
    assert_eq!(global.count(), 0);

    custom_config.clear_cache();
    let mut req = request(109, b"custom.test.", TYPE_A);
    req.custom_upstream = Some(custom_config);
    assert!(!proxy.resolve(req).await.cached);
    assert_eq!(custom.count(), 2);
}

#[tokio::test]
async fn custom_upstream_without_cache_does_not_use_global_cache() {
    let global = Scripted::new("global", Some(BLACKHOLE), 0);
    let custom = Scripted::new("custom", Some(TEST_IP), 0);
    let (routes, errors) = Routes::parse(&["custom"], |_| Ok(custom.clone()));
    assert!(errors.is_empty());
    let custom_config = Arc::new(CustomUpstreamConfig::new(routes, false, 0));
    let proxy = Arc::new(
        Proxy::new(Config {
            upstreams: vec![global.clone()],
            cache_size: 65536,
            ..Config::default()
        })
        .unwrap(),
    );

    for id in [106, 107] {
        let mut req = request(id, b"custom.test.", TYPE_A);
        req.custom_upstream = Some(custom_config.clone());
        assert!(!proxy.resolve(req).await.cached);
    }
    assert_eq!(custom.count(), 2);
    assert_eq!(global.count(), 0);
}

#[tokio::test]
async fn custom_upstream_falls_back_to_global_routes_when_unmatched() {
    let global = Scripted::new("global", Some(TEST_IP), 0);
    let custom = Scripted::new("custom", Some(BLACKHOLE), 0);
    let (routes, errors) = Routes::parse(&["[/only-custom.test/]custom"], |_| Ok(custom.clone()));
    assert!(errors.is_empty());
    let custom_config = Arc::new(CustomUpstreamConfig::new(routes, false, 0));
    let proxy = Arc::new(
        Proxy::new(Config {
            upstreams: vec![global.clone()],
            ..Config::default()
        })
        .unwrap(),
    );

    let mut req = request(108, b"other.test.", TYPE_A);
    req.custom_upstream = Some(custom_config);
    let result = proxy.resolve(req).await;
    assert_eq!(result.upstream.unwrap().address(), "global");
    assert_eq!(global.count(), 1);
    assert_eq!(custom.count(), 0);
}

#[tokio::test]
async fn fastest_checks_all_replies_and_removes_other_addresses() {
    let early = Scripted::new("unspecified", Some(BLACKHOLE), 0);
    let usable = Scripted::new("usable", Some(TEST_IP), 15);
    let p = Arc::new(
        Proxy::new(Config {
            upstreams: vec![early.clone(), usable.clone()],
            mode: UpstreamMode::FastestAddr,
            ..Config::default()
        })
        .unwrap(),
    );
    let response = p.resolve(request(102, b"example.test.", TYPE_A)).await;
    assert_eq!(response.upstream.unwrap().address(), "usable");
    assert_eq!(response.message.answer[0].data, RData::A(Some(TEST_IP)));
    assert_eq!((early.count(), usable.count()), (1, 1));

    let listener = TcpListener::bind(LOOPBACK).await.unwrap();
    let high_port = listener.local_addr().unwrap().port();
    // The response has two loopback candidates. Only the first address has a
    // listener on this high port, so a TCP probe must choose it and discard
    // the unreachable answer.
    struct TwoCandidates;
    impl Upstream for TwoCandidates {
        fn address(&self) -> &str {
            "two-candidates"
        }

        fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
            Box::pin(async {
                let mut reply = Msg::default();
                reply.set_reply(request);
                for ip in [TEST_IP, Ipv4Addr::new(127, 0, 0, 2)] {
                    reply.answer.push(Record::new(
                        request.question[0].name.clone(),
                        TYPE_A,
                        1,
                        RData::A(Some(ip)),
                    ));
                }
                Ok(reply)
            })
        }
    }
    let p = Arc::new(
        Proxy::new(Config {
            upstreams: vec![Arc::new(TwoCandidates)],
            mode: UpstreamMode::FastestAddr,
            fastest_probe_ports: Some([high_port, high_port]),
            ..Config::default()
        })
        .unwrap(),
    );
    let response = p.resolve(request(103, b"example.test.", TYPE_A)).await;
    assert_eq!(response.message.answer.len(), 1);
    assert_eq!(response.message.answer[0].data, RData::A(Some(TEST_IP)));
    assert!(
        timeout(Duration::from_secs(1), listener.accept())
            .await
            .unwrap()
            .is_ok()
    );
}

#[tokio::test]
async fn coalesces_requests_and_recovers_if_leader_is_canceled() {
    let up = Scripted::new("pending", Some(TEST_IP), 100);
    let p = Arc::new(
        Proxy::new(Config {
            upstreams: vec![up.clone()],
            cache_size: 65536,
            pending_requests: true,
            ..Config::default()
        })
        .unwrap(),
    );
    let leader = tokio::spawn({
        let p = p.clone();
        async move { p.resolve(request(40, b"same.test.", TYPE_A)).await }
    });
    timeout(Duration::from_secs(2), async {
        while up.count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let waiter = tokio::spawn({
        let p = p.clone();
        async move { p.resolve(request(41, b"same.TEST.", TYPE_A)).await }
    });
    let second = waiter.await.unwrap();
    assert_eq!(second.message.id, 41);
    assert_eq!(second.message.question[0].name, b"same.TEST.");
    assert_eq!(leader.await.unwrap().message.id, 40);
    assert_eq!(up.count(), 1);

    let leader = tokio::spawn({
        let p = p.clone();
        async move { p.resolve(request(42, b"canceled.test.", TYPE_A)).await }
    });
    timeout(Duration::from_secs(2), async {
        while up.count() == 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let waiter = tokio::spawn({
        let p = p.clone();
        async move { p.resolve(request(43, b"canceled.test.", TYPE_A)).await }
    });
    tokio::task::yield_now().await;
    leader.abort();
    assert_eq!(
        timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap()
            .message
            .id,
        43
    );
    assert_eq!(up.count(), 3);
}

#[tokio::test]
async fn optimistic_cache_returns_stale_records_and_refreshes_once() {
    let up = Scripted::new("cache", Some(TEST_IP), 50);
    let p = Arc::new(
        Proxy::new(Config {
            upstreams: vec![up.clone()],
            cache_size: 65536,
            cache_min_ttl: 2,
            cache_optimistic: Some(OptimisticCache {
                answer_ttl: 45,
                ..OptimisticCache::default()
            }),
            ..Config::default()
        })
        .unwrap(),
    );
    let make_request = || request(7, b"stale.test.", TYPE_A);
    let original = p.resolve(make_request()).await;
    assert!(!original.cached);
    assert_eq!(original.message.answer[0].ttl, 2);
    sleep(Duration::from_secs(2)).await;
    for _ in 0..3 {
        let stale = p.resolve(make_request()).await;
        assert!(stale.cached);
        assert_eq!(stale.message.answer[0].ttl, 45);
    }
    timeout(Duration::from_secs(2), async {
        loop {
            let fresh = p.resolve(make_request()).await;
            if fresh.message.answer[0].ttl <= 2 {
                break;
            }
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(up.count(), 2);
}

#[test]
fn upstream_rules_choose_wildcards_exclusions_ds_and_unqualified() {
    let (routes, errors) = Routes::parse(
        &[
            "# ignored",
            "default",
            "[/example.test/]parent",
            "[/*.one.example.test/]wild",
            "[/one.example.test/]direct",
            "[/two.example.test/]#",
            "[//]single",
            "[/invalid!/]bad",
            "[/missing.example/] ",
        ],
        |endpoint| Ok(Scripted::new(endpoint, Some(TEST_IP), 0)),
    );
    assert_eq!(errors.len(), 2);
    for (domain, qtype, destination) in [
        ("EXAMPLE.TEST.", TYPE_A, "parent"),
        ("ONE.EXAMPLE.TEST.", TYPE_A, "direct"),
        ("child.one.example.test.", TYPE_A, "wild"),
        ("child.two.example.test.", TYPE_A, "default"),
        ("two.example.test.", TYPE_DS, "parent"),
        ("unqualified.", TYPE_TXT, "single"),
        ("outside.test.", TYPE_A, "default"),
    ] {
        assert_eq!(
            routes.select(domain.as_bytes(), qtype == TYPE_DS)[0].address(),
            destination
        );
    }
}

#[test]
fn private_route_validation_matches_go() {
    let private = |addr| is_locally_served(addr);
    let cases = [
        ("success_address", "[/1.0.0.127.in-addr.arpa/]#", None),
        ("success_subnet", "[/127.in-addr.arpa/]#", None),
        ("success_v4_family", "[/in-addr.arpa/]#", None),
        ("success_v6_family", "[/ip6.arpa/]#", None),
        (
            "bad_arpa_domain",
            "[/arpa/]#",
            Some(r#"bad arpa domain name "arpa": not a reversed ip network"#),
        ),
        (
            "not_arpa_subnet",
            "[/hello.world/]#",
            Some(r#"bad arpa domain name "hello.world": not a reversed ip network"#),
        ),
        (
            "non_private_arpa_address",
            "[/1.2.3.4.in-addr.arpa/]#",
            Some(r#"reversed subnet in "1.2.3.4.in-addr.arpa." is not private"#),
        ),
        (
            "non_private_arpa_subnet",
            "[/128.in-addr.arpa/]#",
            Some(r#"reversed subnet in "128.in-addr.arpa." is not private"#),
        ),
        (
            "several_bad",
            "[/non.arpa/1.2.3.4.in-addr.arpa/127.in-addr.arpa/]#",
            Some(
                r#"reversed subnet in "1.2.3.4.in-addr.arpa." is not private
bad arpa domain name "non.arpa": not a reversed ip network"#,
            ),
        ),
        (
            "partial_good",
            "[/a.1.2.3.10.in-addr.arpa/a.10.in-addr.arpa/]#",
            None,
        ),
    ];
    for (name, line, expected) in cases {
        let (routes, errors) = Routes::parse(&["192.168.0.1", line], |endpoint| {
            Ok(Scripted::new(endpoint, Some(TEST_IP), 0))
        });
        assert!(errors.is_empty(), "{name}: {errors:?}");
        let actual = routes
            .validate_private(&private)
            .err()
            .map(|error| error.to_string());
        assert_eq!(actual.as_deref(), expected, "{name}");
    }
}

#[tokio::test]
async fn plain_upstream_replaces_caller_id_and_preserves_caller_reply_id() {
    let server = UdpSocket::bind(LOOPBACK).await.unwrap();
    let addr = server.local_addr().unwrap();
    let helper = tokio::spawn(async move {
        let mut query = [0; 4096];
        let mut wire_ids = Vec::new();
        for _ in 0..16 {
            let (size, peer) = server.recv_from(&mut query).await.unwrap();
            let msg = Msg::unpack(&query[..size]).unwrap();
            wire_ids.push(msg.id);
            server
                .send_to(&answer(&msg, TEST_IP).pack().unwrap(), peer)
                .await
                .unwrap();
        }
        wire_ids.sort_unstable();
        wire_ids.dedup();
        assert!(wire_ids.len() > 1, "all upstream IDs were identical");
    });
    let resolver = PlainUpstream::udp(addr, Duration::from_secs(1));
    let query = request(122, b"example.test.", TYPE_A).message;
    for _ in 0..16 {
        let response = resolver.exchange(&query).await.unwrap();
        assert_eq!(response.id, 122);
    }
    helper.await.unwrap();
}
