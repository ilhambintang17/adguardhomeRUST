#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agh_dnsmsg::{Msg, RData, Record, TYPE_A, TYPE_AAAA, TYPE_DS, TYPE_TXT};
use agh_dnsproxy::{
    Config, Error, Exchange, OptimisticCache, PlainUpstream, Protocol, Proxy, Request, Routes,
    Upstream, UpstreamMode,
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
    // Both address families target the same loopback listener.  Verify a
    // real probe on a high port and only the winning family in the answer.
    struct Mixed;
    impl Upstream for Mixed {
        fn address(&self) -> &str {
            "mixed"
        }

        fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
            Box::pin(async {
                let mut reply = answer(request, TEST_IP);
                reply.answer.push(Record::new(
                    request.question[0].name.clone(),
                    TYPE_AAAA,
                    1,
                    RData::Aaaa(Some(TEST_IP.to_ipv6_mapped())),
                ));
                Ok(reply)
            })
        }
    }
    let p = Arc::new(
        Proxy::new(Config {
            upstreams: vec![Arc::new(Mixed), usable.clone()],
            mode: UpstreamMode::FastestAddr,
            fastest_probe_ports: Some([high_port, high_port]),
            ..Config::default()
        })
        .unwrap(),
    );
    let response = p.resolve(request(103, b"example.test.", TYPE_A)).await;
    assert_eq!(response.message.answer.len(), 1);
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
