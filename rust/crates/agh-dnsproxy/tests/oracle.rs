#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::error::Error;
use std::fmt::Write as _;
use std::io::{BufRead as _, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agh_base::netip::Prefix;
use agh_dnscrypt::{Stamp, StampProtocol, Transport as DnsCryptTransport};
use agh_dnsmsg::{
    Edns0, Msg, RCODE_NAME_ERROR, RData, Record, Soa, Subnet, TYPE_A, TYPE_AAAA, TYPE_ANY,
    TYPE_CNAME, TYPE_PTR, TYPE_SOA,
};
use agh_dnsmsg::{RCODE_FORMAT_ERROR, RCODE_NOT_IMPLEMENTED, RCODE_SERVER_FAILURE};
use agh_dnsproxy::{
    BootstrapFuture, BootstrapResolver, Config, DohVersion, Handler, Handling, ListenerConfig,
    MessageConstructor, PlainUpstream, Proxy, QueryStatistics, RateLimitConfig, Request, Routes,
    Upstream, UpstreamMode, UpstreamStatistics, dot_upstream_with_owned_bootstrap,
    upstream_from_address, upstream_from_address_with_bootstrap,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

const LOOPBACK: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

fn question(id: u16, name: &[u8], kind: u16, edns: u16) -> Msg {
    let mut msg = Msg::default();
    msg.set_question(name.to_vec(), kind);
    msg.id = id;
    if edns != 0 {
        msg.set_edns0(edns, id & 4 != 0);
    }
    msg
}

fn reverse_ipv6_name(address: Ipv6Addr) -> Vec<u8> {
    let octets = address.octets();
    let mut name = Vec::with_capacity(9 + 128);
    for byte in octets.iter().rev() {
        for nibble in [byte & 0x0f, byte >> 4] {
            name.push(b"0123456789abcdef"[usize::from(nibble)]);
            name.push(b'.');
        }
    }
    name.extend_from_slice(b"ip6.arpa.");
    name
}

#[derive(Clone, Copy)]
struct StubBehavior {
    delay: Duration,
    fail: bool,
    unspecified: bool,
    octet: u8,
}

impl Default for StubBehavior {
    fn default() -> Self {
        Self {
            delay: Duration::ZERO,
            fail: false,
            unspecified: false,
            octet: 1,
        }
    }
}

fn stub_reply(req: &Msg, udp: bool, behavior: StubBehavior) -> Msg {
    let mut response = Msg {
        recursion_available: true,
        authenticated_data: true,
        authoritative: true,
        ..Msg::default()
    };
    response.set_reply(req);
    let q = &req.question[0];
    if udp && q.name.starts_with(b"truncated.") {
        response.truncated = true;
        return response;
    }
    if q.name.starts_with(b"nxdomain.") {
        response.rcode = RCODE_NAME_ERROR;
        response.ns.push(Record::new(
            q.name.clone(),
            TYPE_SOA,
            120,
            RData::Soa(Box::new(Soa {
                ns: b"ns.example.".to_vec(),
                mbox: b"admin.example.".to_vec(),
                serial: 1,
                refresh: 60,
                retry: 60,
                expire: 60,
                minttl: 80,
            })),
        ));
        return response;
    }
    if q.qtype == TYPE_PTR {
        let target = if behavior.octet == 2 {
            b"local.example.test.".to_vec()
        } else {
            b"global.example.test.".to_vec()
        };
        response.answer.push(Record::new(
            q.name.clone(),
            TYPE_PTR,
            120,
            RData::Ptr(target),
        ));
        return response;
    }
    if q.name.starts_with(b"soa.") && q.qtype == TYPE_AAAA {
        response.ns.push(Record::new(
            q.name.clone(),
            TYPE_SOA,
            50,
            RData::Soa(Box::new(Soa {
                ns: b"ns.example.test.".to_vec(),
                mbox: b"admin.example.test.".to_vec(),
                serial: 1,
                refresh: 60,
                retry: 60,
                expire: 60,
                minttl: 50,
            })),
        ));
        return response;
    }
    if q.name.starts_with(b"cname.") {
        let target = b"terminal.example.test.".to_vec();
        response.answer.push(Record::new(
            q.name.clone(),
            TYPE_CNAME,
            3600,
            RData::Cname(target.clone()),
        ));
        if q.qtype == TYPE_A {
            response.answer.push(Record::new(
                target,
                TYPE_A,
                3600,
                RData::A(Some(Ipv4Addr::new(192, 0, 2, 1))),
            ));
        }
        return response;
    }
    if q.name.starts_with(b"filtered.") {
        if q.qtype == TYPE_AAAA {
            response.answer.push(Record::new(
                q.name.clone(),
                TYPE_AAAA,
                120,
                RData::Aaaa(Some(Ipv6Addr::from([
                    0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 5, 6, 7, 8,
                ]))),
            ));
            response.answer.push(Record::new(
                q.name.clone(),
                TYPE_CNAME,
                120,
                RData::Cname(b"another.example.test.".to_vec()),
            ));
        }
        return response;
    }
    if q.qtype != TYPE_A {
        return response;
    }
    let count = if q.name.starts_with(b"large.") { 50 } else { 1 };
    for octet in 1..=count {
        response.answer.push(Record::new(
            q.name.clone(),
            TYPE_A,
            120,
            RData::A(Some(if octet == 1 && behavior.unspecified {
                Ipv4Addr::UNSPECIFIED
            } else {
                Ipv4Addr::new(192, 0, 2, if octet == 1 { behavior.octet } else { octet })
            })),
        ));
    }
    if let Some(opt) = req.edns0() {
        response.set_edns0(opt.udp_size(), opt.do_bit());
        if q.name.starts_with(b"ecs.")
            && let RData::Opt(options) = &opt.data
        {
            for option in options {
                if let Edns0::Subnet(subnet) = option
                    && let Some(opt) = response.edns0_mut()
                    && let RData::Opt(resp_options) = &mut opt.data
                {
                    let mut echo = subnet.clone();
                    echo.source_scope = 16;
                    resp_options.push(Edns0::Subnet(echo));
                }
            }
        }
    }
    response.compress = true;
    response
}

async fn exchange(server: SocketAddr, packet: &[u8], udp: bool) -> String {
    let mut receive = vec![0; 65_535];
    // Keep the client deadline aligned with rust/oracle/dnsproxy/main.go,
    // which sets the same 250 ms deadline on both UDP and TCP connections.
    let result = timeout(Duration::from_millis(250), async {
        if udp {
            let conn = UdpSocket::bind(LOOPBACK).await.unwrap();
            conn.connect(server).await.unwrap();
            conn.send(packet).await.unwrap();
            let n = conn.recv(&mut receive).await.unwrap();
            receive.truncate(n);
        } else {
            let mut conn = TcpStream::connect(server).await.unwrap();
            conn.write_u16(u16::try_from(packet.len()).unwrap())
                .await
                .unwrap();
            conn.write_all(packet).await.unwrap();
            let size = usize::from(conn.read_u16().await.unwrap());
            receive.truncate(size);
            conn.read_exact(&mut receive).await.unwrap();
        }
    })
    .await;
    if udp && result.is_err() {
        return String::from("timeout");
    }
    result.unwrap();
    hex(&receive)
}

struct Stub {
    address: SocketAddr,
    udp: Arc<AtomicU64>,
    tcp: Arc<AtomicU64>,
    _tasks: JoinSet<()>,
}

impl Stub {
    async fn start(behavior: StubBehavior) -> Self {
        let mut pair = None;
        for _ in 0..32 {
            let udp_socket = UdpSocket::bind(LOOPBACK).await.unwrap();
            let address = udp_socket.local_addr().unwrap();
            match TcpListener::bind(address).await {
                Ok(listener) => {
                    pair = Some((listener, udp_socket, address));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => panic!("binding TCP side of localhost stub: {error}"),
            }
        }
        let (listener, udp_socket, address) = match pair {
            Some(pair) => pair,
            None => panic!("could not reserve a free localhost UDP/TCP port pair"),
        };
        let udp = Arc::new(AtomicU64::new(0));
        let tcp = Arc::new(AtomicU64::new(0));
        let mut tasks = JoinSet::new();
        let count = udp.clone();
        tasks.spawn(async move {
            let mut buf = vec![0; 65_535];
            loop {
                let (n, addr) = udp_socket.recv_from(&mut buf).await.unwrap();
                let req = Msg::unpack(&buf[..n]).unwrap();
                count.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(behavior.delay).await;
                let resp = stub_reply(&req, true, behavior).pack().unwrap();
                udp_socket.send_to(&resp, addr).await.unwrap();
            }
        });
        let count = tcp.clone();
        tasks.spawn(async move {
            let mut buf = vec![0; 65_535];
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let len = usize::from(conn.read_u16().await.unwrap());
                conn.read_exact(&mut buf[..len]).await.unwrap();
                let req = Msg::unpack(&buf[..len]).unwrap();
                count.fetch_add(1, Ordering::Relaxed);
                if behavior.fail {
                    continue;
                }
                tokio::time::sleep(behavior.delay).await;
                let resp = stub_reply(&req, false, behavior).pack().unwrap();
                conn.write_u16(u16::try_from(resp.len()).unwrap())
                    .await
                    .unwrap();
                conn.write_all(&resp).await.unwrap();
            }
        });
        Self {
            address,
            udp,
            tcp,
            _tasks: tasks,
        }
    }

    async fn shutdown(mut self) {
        self._tasks.shutdown().await;
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Options {
    cache_size: usize,
    use_tcp: bool,
    refuse_any: bool,
    dns64: bool,
    max_ttl: u32,
    rate_limit: usize,
    allowlisted: bool,
    ecs: bool,
    dnssec: bool,
    upstream_case: &'static str,
    concurrent: bool,
    messages: bool,
}

/// The oracle's marked constructor.
struct Marked;

fn marked(request: &Msg, rcode: u16) -> Msg {
    let mut response = Msg {
        recursion_available: true,
        ..Msg::default()
    };
    response.set_rcode(request, rcode);
    response.authoritative = true;
    response
}

impl MessageConstructor for Marked {
    fn nxdomain(&self, request: &Msg) -> Msg {
        marked(request, RCODE_NAME_ERROR)
    }
    fn servfail(&self, request: &Msg) -> Msg {
        marked(request, RCODE_SERVER_FAILURE)
    }
    fn not_implemented(&self, request: &Msg) -> Msg {
        marked(request, RCODE_NOT_IMPLEMENTED)
    }
    fn format_error(&self, request: &Msg) -> Msg {
        marked(request, RCODE_FORMAT_ERROR)
    }
}

/// Notes the statistics of each request by its ID, as the oracle does.
struct Recorder {
    main: String,
    lines: Arc<Mutex<HashMap<u16, String>>>,
}

impl Handler for Recorder {
    fn handle<'a>(&'a self, proxy: &'a Arc<Proxy>, request: Request) -> Handling<'a> {
        Box::pin(async move {
            let id = request.message.id;
            let resolution = proxy.resolve(request).await;
            let tag = |address: &str| {
                if address.contains(&self.main) {
                    "main"
                } else {
                    "other"
                }
            };
            let list = |statistics: &[UpstreamStatistics]| {
                statistics.iter().fold(String::new(), |mut text, one| {
                    let (tag, failed) = (tag(&one.address), one.error.is_some());
                    write!(text, "{tag},{failed},{};", one.cached).unwrap();
                    text
                })
            };
            let QueryStatistics { main, fallback } = &resolution.statistics;
            let used = resolution
                .upstream
                .as_ref()
                .map_or("-", |upstream| tag(upstream.address()));
            // Go has no statistics at all when it asked no upstream.
            if !main.is_empty() || !fallback.is_empty() {
                let line = format!("m={} f={} u={used}", list(main), list(fallback));
                self.lines.lock().unwrap().insert(id, line);
            }
            Some(resolution.message)
        })
    }
}

async fn run_script(
    oracle: &mut impl Write,
    options: Options,
    queries: Vec<(bool, Msg)>,
) -> String {
    let mut behavior = StubBehavior::default();
    let mut other_behavior = StubBehavior {
        octet: 2,
        ..StubBehavior::default()
    };
    match options.upstream_case {
        "parallel" | "pending" => behavior.delay = Duration::from_millis(100),
        "fastest" => {
            behavior.unspecified = true;
            other_behavior.delay = Duration::from_millis(30);
        }
        "fallback" => behavior.fail = true,
        "fallback-fail" => {
            behavior.fail = true;
            other_behavior.fail = true;
        }
        _ => {}
    }
    let stub = Stub::start(behavior).await;
    let deadline = Duration::from_millis(300);
    let upstream = if options.use_tcp || behavior.fail {
        PlainUpstream::tcp(stub.address, deadline)
    } else {
        PlainUpstream::udp(stub.address, deadline)
    };
    let mut config = Config {
        upstreams: vec![Arc::new(upstream)],
        cache_size: options.cache_size,
        ecs: options.ecs,
        dnssec: options.dnssec,
        rate_limit: (options.rate_limit > 0).then(|| RateLimitConfig {
            requests_per_second: options.rate_limit,
            ipv4_prefix: 24,
            ipv6_prefix: 56,
            allow: options
                .allowlisted
                .then(|| Prefix::parse("127.0.0.1/32").unwrap())
                .into_iter()
                .collect(),
        }),
        refuse_any: options.refuse_any,
        dns64: options
            .dns64
            .then_some(Prefix::parse("64:ff9b::/96").unwrap())
            .into_iter()
            .collect(),
        cache_max_ttl: options.max_ttl,
        pending_requests: options.upstream_case == "pending",
        ..Config::default()
    };
    let other = if matches!(
        options.upstream_case,
        "fastest" | "parallel" | "fallback" | "fallback-fail" | "routes" | "dns64-ptr"
    ) {
        let other = Stub::start(other_behavior).await;
        let upstream = Arc::new(PlainUpstream::udp(other.address, deadline));
        match options.upstream_case {
            "fastest" => {
                config.mode = UpstreamMode::FastestAddr;
                config.upstreams.push(upstream);
            }
            "parallel" => {
                config.mode = UpstreamMode::Parallel;
                config.upstreams.push(upstream);
            }
            "fallback" => config.fallbacks.push(upstream),
            "fallback-fail" => config
                .fallbacks
                .push(Arc::new(PlainUpstream::tcp(other.address, deadline))),
            "routes" => {
                let primary = stub.address.to_string();
                let (routes, errors) = Routes::parse(
                    &[
                        primary.clone(),
                        format!("[/*.example.test/]{}", other.address),
                        "[/excepted.example.test/]#".into(),
                    ],
                    |address| -> Result<Arc<dyn Upstream>, agh_dnsproxy::Error> {
                        Ok(Arc::new(PlainUpstream::udp(
                            address.parse().unwrap(),
                            deadline,
                        )))
                    },
                );
                assert!(errors.is_empty());
                config.routes = routes;
            }
            "dns64-ptr" => {
                let address = other.address.to_string();
                let (routes, errors) = Routes::parse(
                    &[address],
                    |address| -> Result<Arc<dyn Upstream>, agh_dnsproxy::Error> {
                        Ok(Arc::new(PlainUpstream::udp(
                            address.parse().unwrap(),
                            deadline,
                        )))
                    },
                );
                assert!(errors.is_empty());
                config.private_routes = Some(routes);
            }
            _ => unreachable!(),
        }
        Some(other)
    } else {
        None
    };
    let lines = Arc::new(Mutex::new(HashMap::new()));
    config.handler = Some(Arc::new(Recorder {
        main: stub.address.to_string(),
        lines: lines.clone(),
    }));
    if options.messages {
        config.messages = Some(Arc::new(Marked));
    }
    let proxy = Arc::new(Proxy::new(config).unwrap());
    let running = proxy
        .listen(ListenerConfig {
            udp: vec![LOOPBACK],
            tcp: vec![LOOPBACK],
            ..ListenerConfig::default()
        })
        .await
        .unwrap();
    let mut replies = Vec::new();
    let mut args = Vec::new();
    let mut parallel = JoinSet::new();
    let mut ids = Vec::new();
    let expected_parallel_requests =
        (options.upstream_case == "parallel").then_some(queries.len() as u64);
    for (i, (udp, request)) in queries.into_iter().enumerate() {
        ids.push(request.id);
        let wire = request.pack().unwrap();
        let protocol = if udp { "udp" } else { "tcp" };
        args.push(format!(
            "{{\"network\":\"{protocol}\",\"wire\":\"{}\"}}",
            hex(&wire)
        ));
        let addr = if udp { running.udp[0] } else { running.tcp[0] };
        if options.concurrent {
            replies.push(String::new());
            parallel.spawn(async move { (i, exchange(addr, &wire, udp).await) });
        } else {
            replies.push(format!("\"{}\"", exchange(addr, &wire, udp).await));
        }
    }
    while let Some(reply) = parallel.join_next().await {
        let (i, reply) = reply.unwrap();
        replies[i] = format!("\"{reply}\"");
    }
    if let (Some(expected), Some(other)) = (expected_parallel_requests, other.as_ref()) {
        assert!(
            timeout(Duration::from_secs(2), async {
                while stub.udp.load(Ordering::Relaxed) < expected
                    || other.udp.load(Ordering::Relaxed) < expected
                {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .is_ok(),
            "parallel upstream requests did not reach both stubs"
        );
    }
    let counts = (
        stub.udp.load(Ordering::Relaxed),
        stub.tcp.load(Ordering::Relaxed),
        other
            .as_ref()
            .map_or(0, |stub| stub.udp.load(Ordering::Relaxed)),
        other
            .as_ref()
            .map_or(0, |stub| stub.tcp.load(Ordering::Relaxed)),
    );
    running.shutdown().await;
    stub.shutdown().await;
    if let Some(other) = other {
        other.shutdown().await;
    }
    // Stop Rust's sockets before asking the Go oracle to bind its own
    // ephemeral localhost ports. Otherwise the two sides can race while
    // reusing the same TCP port for a UDP socket.
    writeln!(
        oracle,
        "{{\"cache_size\":{},\"use_tcp_upstream\":{},\"refuse_any\":{},\"dns64\":{},\"max_ttl\":{},\"rate_limit\":{},\"allowlisted\":{},\"ecs\":{},\"dnssec\":{},\"upstream_case\":\"{}\",\"concurrent\":{},\"messages\":{},\"queries\":[{}]}}",
        options.cache_size,
        options.use_tcp,
        options.refuse_any,
        options.dns64,
        options.max_ttl,
        options.rate_limit,
        options.allowlisted,
        options.ecs,
        options.dnssec,
        options.upstream_case,
        options.concurrent,
        options.messages,
        args.join(",")
    )
    .unwrap();
    let stats = if options.concurrent {
        String::new()
    } else {
        let lines = lines.lock().unwrap();
        let quoted: Vec<_> = ids
            .iter()
            .map(|id| format!("\"{}\"", lines.get(id).map_or("", String::as_str)))
            .collect();
        format!(",\"stats\":[{}]", quoted.join(","))
    };
    format!(
        "{{\"ok\":{{\"replies\":[{}],\"udp\":{},\"tcp\":{},\"other_udp\":{},\"other_tcp\":{}{stats}}}}}",
        replies.join(","),
        counts.0,
        counts.1,
        counts.2,
        counts.3,
    )
}

/// Runs one script against both proxies and returns Rust's and Go's results.
///
/// Both caches count the remaining TTL in whole wall-clock seconds, and the
/// two sides run one after the other.  A cached answer's TTL can therefore
/// differ when a second starts during either run.  Such a mismatch says
/// nothing, so the script runs again if TTLs are all that differ.
async fn compare_script(
    input: &mut std::process::ChildStdin,
    output: &mut impl std::io::BufRead,
    options: Options,
    queries: Vec<(bool, Msg)>,
) -> (String, String) {
    let second = || std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let mut attempts = 0;
    loop {
        let start = second();
        let rust = run_script(input, options, queries.clone()).await;
        let mut go = String::new();
        output.read_line(&mut go).unwrap();
        go.truncate(go.trim_end().len());
        attempts += 1;
        if go == rust
            || options.cache_size == 0
            || second() == start
            || attempts == 5
            || !ttl_only_difference(&go, &rust)
        {
            return (rust, go);
        }
    }
}

/// Whether two oracle results differ in the TTLs of their replies only.
fn ttl_only_difference(left: &str, right: &str) -> bool {
    let without_ttls = |text: &str| {
        let bytes: Vec<u8> = (0..text.len() / 2)
            .map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok())
            .collect::<Option<_>>()?;
        let mut message = Msg::unpack(&bytes).ok()?;
        for record in message
            .answer
            .iter_mut()
            .chain(&mut message.ns)
            .chain(&mut message.extra)
        {
            if record.rtype != agh_dnsmsg::TYPE_OPT {
                record.ttl = 0;
            }
        }
        message.pack().ok()
    };
    let (left, right): (Vec<_>, Vec<_>) = (left.split('"').collect(), right.split('"').collect());
    left.len() == right.len()
        && left
            .iter()
            .zip(&right)
            .all(|(a, b)| a == b || without_ttls(a).is_some_and(|a| without_ttls(b) == Some(a)))
}

#[test]
fn only_ttl_differences_are_retried() {
    let reply = |ttl, octet| {
        let mut message = question(7, b"example.test.", TYPE_A, 0);
        message.response = true;
        message.answer.push(Record::new(
            b"example.test.".to_vec(),
            TYPE_A,
            ttl,
            RData::A(Some(Ipv4Addr::new(192, 0, 2, octet))),
        ));
        format!(
            "{{\"replies\":[\"{}\"],\"udp\":1}}",
            hex(&message.pack().unwrap())
        )
    };
    assert!(ttl_only_difference(&reply(120, 1), &reply(119, 1)));
    assert!(!ttl_only_difference(&reply(120, 1), &reply(120, 2)));
    assert!(!ttl_only_difference(&reply(120, 1), &reply(119, 2)));
    assert!(!ttl_only_difference(
        &reply(120, 1),
        &reply(120, 1).replace("\"udp\":1", "\"udp\":2")
    ));
}

struct Oracle(std::path::PathBuf);

impl Oracle {
    fn build() -> Self {
        static BUILD_COUNTER: AtomicU64 = AtomicU64::new(0);
        let crate_path = Path::new(env!("CARGO_MANIFEST_DIR"));
        let repo = crate_path.ancestors().nth(3).unwrap();
        let path = repo.join(format!(
            "rust/target/dnsproxy-oracle-{}-{}",
            std::process::id(),
            BUILD_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        assert!(
            Command::new("go")
                .current_dir(repo)
                .args(["build", "-o"])
                .arg(&path)
                .arg("./rust/oracle/dnsproxy")
                .status()
                .unwrap()
                .success()
        );
        Self(path)
    }

    fn spawn(&self) -> std::process::Child {
        Command::new(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    }
}

struct OracleChild(std::process::Child);

impl Drop for OracleChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn go_address_result(
    input: &mut std::process::ChildStdin,
    output: &mut std::io::BufReader<std::process::ChildStdout>,
    address: &str,
) -> String {
    go_address_field(input, output, address, "address")
}

fn go_address_field(
    input: &mut std::process::ChildStdin,
    output: &mut std::io::BufReader<std::process::ChildStdout>,
    address: &str,
    field: &str,
) -> String {
    writeln!(input, "{{\"mode\":\"address\",\"address\":\"{address}\"}}").unwrap();
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let marker = format!("\"{field}\":\"");
    let start = line.find(&marker).unwrap() + marker.len();
    let mut value = String::new();
    let mut chars = line[start..].chars();
    while let Some(character) = chars.next() {
        match character {
            '"' => return value,
            '\\' => match chars.next().unwrap() {
                '"' => value.push('"'),
                '\\' => value.push('\\'),
                'n' => value.push('\n'),
                'r' => value.push('\r'),
                't' => value.push('\t'),
                escaped => value.push(escaped),
            },
            character => value.push(character),
        }
    }
    panic!("unterminated {field} in Go oracle result: {line}")
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn plain_proxy_go() {
    let oracle = Oracle::build();
    let mut oracle = OracleChild(oracle.spawn());
    let mut oracle_input = oracle.0.stdin.take().unwrap();
    let mut oracle_output = std::io::BufReader::new(oracle.0.stdout.take().unwrap());
    let ecs_query = |id, ip| {
        let mut query = question(id, b"ecs.example.test.", TYPE_A, 1232);
        if let Some(opt) = query.edns0_mut()
            && let RData::Opt(options) = &mut opt.data
        {
            options.push(Edns0::Subnet(Subnet {
                family: 1,
                source_netmask: 24,
                source_scope: 0,
                address: Some(Ipv4Addr::new(192, 0, ip, 0).into()),
            }));
        }
        query
    };
    let dns64_ptr = reverse_ipv6_name("64:ff9b::c000:201".parse().unwrap());
    let fixed = [
        (
            Options {
                upstream_case: "parallel",
                ..Options::default()
            },
            vec![(true, question(51, b"example.test.", TYPE_A, 0))],
        ),
        (
            Options {
                upstream_case: "fastest",
                ..Options::default()
            },
            vec![(false, question(52, b"example.test.", TYPE_A, 0))],
        ),
        (
            Options {
                upstream_case: "fallback",
                ..Options::default()
            },
            vec![(true, question(53, b"example.test.", TYPE_A, 0))],
        ),
        (
            Options {
                upstream_case: "routes",
                ..Options::default()
            },
            vec![
                (true, question(54, b"example.test.", TYPE_A, 0)),
                (true, question(55, b"child.example.test.", TYPE_A, 0)),
                (false, question(56, b"excepted.example.test.", TYPE_A, 0)),
            ],
        ),
        (
            Options {
                upstream_case: "pending",
                concurrent: true,
                cache_size: 65536,
                ..Options::default()
            },
            vec![
                (true, question(57, b"Same.example.test.", TYPE_A, 0)),
                (true, question(58, b"Same.example.test.", TYPE_A, 0)),
                (false, question(59, b"Same.example.test.", TYPE_A, 0)),
            ],
        ),
        (
            Options::default(),
            vec![
                (true, question(10, b"example.test.", TYPE_A, 0)),
                (false, question(11, b"case.Example.test.", TYPE_A, 1232)),
                (true, question(12, b"truncated.example.test.", TYPE_A, 0)),
                (true, question(13, b"nxdomain.example.test.", TYPE_A, 1232)),
                (
                    true,
                    Msg {
                        id: 14,
                        ..Msg::default()
                    },
                ),
            ],
        ),
        (
            Options {
                use_tcp: true,
                refuse_any: true,
                ..Options::default()
            },
            vec![
                (true, question(15, b"large.example.test.", TYPE_A, 0)),
                (true, question(16, b"large.example.test.", TYPE_A, 1232)),
                (false, question(17, b"large.example.test.", TYPE_A, 0)),
                (true, question(18, b"example.test.", TYPE_ANY, 0)),
            ],
        ),
        (
            Options {
                cache_size: 65536,
                max_ttl: 96,
                ..Options::default()
            },
            vec![
                (true, question(19, b"Example.test.", TYPE_A, 0)),
                (true, question(20, b"example.test.", TYPE_A, 0)),
                (false, question(21, b"example.test.", TYPE_A, 0)),
                (true, question(22, b"nxdomain.example.test.", TYPE_A, 0)),
                (true, question(23, b"nxdomain.example.test.", TYPE_A, 0)),
            ],
        ),
        (
            Options {
                rate_limit: 1,
                ..Options::default()
            },
            vec![
                (true, question(31, b"example.test.", TYPE_A, 0)),
                (true, question(32, b"example.test.", TYPE_A, 0)),
                (false, question(33, b"example.test.", TYPE_A, 0)),
            ],
        ),
        (
            Options {
                rate_limit: 1,
                allowlisted: true,
                ..Options::default()
            },
            vec![
                (true, question(31, b"example.test.", TYPE_A, 0)),
                (true, question(32, b"example.test.", TYPE_A, 0)),
            ],
        ),
        (
            Options {
                cache_size: 65536,
                ecs: true,
                dnssec: true,
                ..Options::default()
            },
            vec![
                (true, ecs_query(34, 1)),
                (true, ecs_query(35, 2)),
                (true, ecs_query(36, 4)),
                (false, question(37, b"example.test.", TYPE_A, 0)),
            ],
        ),
        (
            Options {
                dns64: true,
                ..Options::default()
            },
            vec![(true, question(24, b"example.test.", TYPE_AAAA, 0))],
        ),
        (
            Options {
                dns64: true,
                ..Options::default()
            },
            vec![(true, question(61, b"soa.example.test.", TYPE_AAAA, 0))],
        ),
        (
            Options {
                dns64: true,
                ..Options::default()
            },
            vec![(true, question(62, b"cname.example.test.", TYPE_AAAA, 0))],
        ),
        (
            Options {
                dns64: true,
                ..Options::default()
            },
            vec![(true, question(63, b"filtered.example.test.", TYPE_AAAA, 0))],
        ),
        (
            Options {
                dns64: true,
                upstream_case: "dns64-ptr",
                ..Options::default()
            },
            vec![
                (true, question(64, &dns64_ptr, TYPE_PTR, 0)),
                (true, question(65, b"8.8.8.8.in-addr.arpa.", TYPE_PTR, 0)),
            ],
        ),
    ];
    let private = |id, edns| question(id, b"1.0.168.192.in-addr.arpa.", TYPE_PTR, edns);
    let mut fixed = Vec::from(fixed);
    for messages in [false, true] {
        let defaults = Options {
            messages,
            ..Options::default()
        };
        // A private name with no private upstreams, a request without
        // questions, and a refused ANY.
        fixed.push((
            Options {
                refuse_any: true,
                ..defaults
            },
            vec![
                (true, private(71, 1232)),
                (false, private(72, 0)),
                (true, question(73, b"example.test.", TYPE_ANY, 1232)),
                (
                    true,
                    Msg {
                        id: 74,
                        ..Msg::default()
                    },
                ),
            ],
        ));
        fixed.push((
            Options {
                upstream_case: "fallback-fail",
                ..defaults
            },
            vec![
                (true, question(75, b"example.test.", TYPE_A, 1232)),
                (false, question(76, b"example.test.", TYPE_A, 0)),
            ],
        ));
    }
    let mut exact = 0;
    for (opts, queries) in fixed {
        let details = format!("{opts:?} {queries:?}");
        let (rust, go) = compare_script(&mut oracle_input, &mut oracle_output, opts, queries).await;
        assert_eq!(go, rust, "{details}");
        exact += 1;
    }
    let fuzz_secs: u64 = std::env::var("AGH_FUZZ_SECS")
        .map(|n| n.parse().unwrap())
        .unwrap_or(3);
    let deadline = Instant::now() + Duration::from_secs(fuzz_secs);
    let seed_start = std::env::var("AGH_FUZZ_SEED")
        .map(|seed| seed.parse().unwrap())
        .unwrap_or(0x1829_3644_194b_715bu64);
    let mut seed = seed_start;
    while Instant::now() < deadline {
        // AGH_FUZZ_SEED set to this value replays the script first.
        let script_seed = seed;
        let mut queries = Vec::with_capacity(24);
        let opts = Options {
            use_tcp: seed & 4 != 0,
            messages: seed & 16 != 0,
            cache_size: if seed & 32 != 0 { 65536 } else { 0 },
            refuse_any: seed & 64 != 0,
            ..Options::default()
        };
        for i in 0..24 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            // Few names, so that some answers come from the cache.
            let mut name = format!("{:x}.example.test.", seed >> 60);
            let mut kind = [TYPE_A, TYPE_AAAA, TYPE_ANY][(seed % 3) as usize];
            if seed >> 8 & 7 == 0 {
                name = "1.0.168.192.in-addr.arpa.".into();
                kind = TYPE_PTR;
            }
            let edns = [0, 128, 512, 1232][(seed as usize >> 4) & 3];
            queries.push((seed & 8 != 0, question(i, name.as_bytes(), kind, edns)));
        }
        let (rust, go) = compare_script(&mut oracle_input, &mut oracle_output, opts, queries).await;
        assert_eq!(
            go, rust,
            "script seed {script_seed} ({script_seed:#x}), script {exact} of run seed {seed_start}"
        );
        exact += 1;
    }
    drop(oracle_input);
    assert!(oracle.0.wait().unwrap().success());
    eprintln!(
        "{exact} scripts, 0 differences, seed {seed_start} ({seed_start:#x}), random phase {fuzz_secs}s"
    );
}

#[tokio::test]
async fn upstream_address_parser_matches_go() {
    let oracle = Oracle::build();
    let mut oracle = OracleChild(oracle.spawn());
    let mut oracle_input = oracle.0.stdin.take().unwrap();
    let mut oracle_output = std::io::BufReader::new(oracle.0.stdout.take().unwrap());
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let mut addresses = vec![
        "127.0.0.1",
        "[::1]",
        "udp://127.0.0.1:53053",
        "tcp://127.0.0.1:53053",
        "tls://127.0.0.1:53053",
        "https://127.0.0.1:53053/dns-query",
        "h3://127.0.0.1:53053/dns-query",
        "quic://127.0.0.1:53053",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let stamp = |protocol, path: &[u8]| Stamp {
        protocol,
        properties: 0,
        address: b"127.0.0.1:53053".to_vec(),
        provider: b"dns.example.com".to_vec(),
        public_key: vec![0x31; 32],
        hashes: Vec::new(),
        path: path.to_vec(),
    };
    addresses.extend([
        stamp(StampProtocol::Plain, b"").encode(),
        stamp(StampProtocol::Dot, b"").encode(),
        stamp(StampProtocol::Doh, b"/dns-query").encode(),
        stamp(StampProtocol::Doq, b"").encode(),
        stamp(StampProtocol::DnsCrypt, b"").encode(),
    ]);

    for address in addresses {
        let go_address = go_address_result(&mut oracle_input, &mut oracle_output, &address);
        let rust_upstream = upstream_from_address(
            &address,
            tls.clone(),
            DohVersion::Auto,
            DnsCryptTransport::Udp,
            512,
            Duration::from_secs(1),
        )
        .await
        .unwrap_or_else(|error| panic!("Rust rejected {address}: {error}"));
        assert_eq!(rust_upstream.address(), go_address, "address {address}");
    }
    let invalid_addresses = [
        "other://127.0.0.1",
        "quic://127.0.0.1:70000",
        "127.0.0.1:",
        "12345.1.1.1:1234567",
        ":1234567",
        ":53",
        "!!!",
        "123",
        "tcp://12345.1.1.1:1234567",
        "tcp://:1234567",
        "tcp://host:",
        "tcp://:53",
        "tcp://!!!",
        "tcp://123",
    ];
    for address in invalid_addresses {
        let go_error = go_address_field(&mut oracle_input, &mut oracle_output, address, "err");
        let rust_error = upstream_from_address(
            address,
            tls.clone(),
            DohVersion::Auto,
            DnsCryptTransport::Udp,
            512,
            Duration::from_secs(1),
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("Rust accepted invalid address {address}"));
        assert_eq!(rust_error.to_string(), go_error, "address {address}");
    }
}

#[tokio::test]
async fn invalid_sdns_addresses_match_go() {
    let oracle = Oracle::build();
    let mut oracle = OracleChild(oracle.spawn());
    let mut oracle_input = oracle.0.stdin.take().expect("Go oracle stdin missing");
    let mut oracle_output =
        std::io::BufReader::new(oracle.0.stdout.take().expect("Go oracle stdout missing"));
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("supported TLS versions")
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let mut differences = Vec::new();
    for address in ["sdns://", "sdns://!", "sdns://AA", "sdns://_w"] {
        let go_error = go_address_field(&mut oracle_input, &mut oracle_output, address, "err");
        let rust_result = upstream_from_address(
            address,
            tls.clone(),
            DohVersion::Auto,
            DnsCryptTransport::Udp,
            512,
            Duration::from_secs(1),
        )
        .await;
        match rust_result {
            Err(rust_error) if rust_error.to_string() == go_error => {}
            Err(rust_error) => differences.push(format!(
                "{address}: Rust={:?}, Go={go_error:?}",
                rust_error.to_string()
            )),
            Ok(_) => differences.push(format!("Rust accepted invalid stamp {address}")),
        }
    }
    assert!(
        differences.is_empty(),
        "stamp parser differences: {differences:#?}"
    );
}

#[tokio::test]
async fn quic_upstream_construction_matches_go_without_socket_access() {
    let oracle = Oracle::build();
    let mut oracle = OracleChild(oracle.spawn());
    let mut oracle_input = oracle.0.stdin.take().expect("Go oracle stdin missing");
    let mut oracle_output =
        std::io::BufReader::new(oracle.0.stdout.take().expect("Go oracle stdout missing"));
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("supported TLS versions")
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();

    for address in ["h3://127.0.0.1:53053/dns-query", "quic://127.0.0.1:53053"] {
        let go_address = go_address_result(&mut oracle_input, &mut oracle_output, address);
        let rust_upstream = upstream_from_address(
            address,
            tls.clone(),
            DohVersion::Auto,
            DnsCryptTransport::Udp,
            512,
            Duration::from_secs(1),
        )
        .await
        .unwrap_or_else(|error| panic!("Rust constructor failed for {address}: {error}"));
        assert_eq!(rust_upstream.address(), go_address, "address {address}");
    }
}

struct FixedBootstrap(Vec<IpAddr>);

impl BootstrapResolver for FixedBootstrap {
    fn resolve<'a>(&'a self, _host: &'a str) -> BootstrapFuture<'a> {
        let addresses = self.0.clone();
        Box::pin(async move { Ok(addresses) })
    }
}

struct DelayedBootstrap {
    delay: Duration,
    addresses: Vec<IpAddr>,
    calls: Arc<AtomicU64>,
}

impl BootstrapResolver for DelayedBootstrap {
    fn resolve<'a>(&'a self, _host: &'a str) -> BootstrapFuture<'a> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let delay = self.delay;
        let addresses = self.addresses.clone();
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            Ok(addresses)
        })
    }
}

#[tokio::test]
async fn borrowed_bootstrap_constructor_remains_eager() -> Result<(), Box<dyn Error + Send + Sync>>
{
    let deadline = Duration::from_millis(100);
    let calls = Arc::new(AtomicU64::new(0));
    let bootstrap = DelayedBootstrap {
        delay: deadline * 2,
        addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        calls: calls.clone(),
    };
    let started = Instant::now();
    let _upstream = timeout(
        deadline * 3,
        upstream_from_address_with_bootstrap(
            "tls://bootstrap-timeout.invalid",
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
            DohVersion::Auto,
            DnsCryptTransport::Udp,
            512,
            deadline,
            &bootstrap,
        ),
    )
    .await??;
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(
        started.elapsed() >= bootstrap.delay,
        "borrowed bootstrap constructor returned before resolving its input"
    );
    Ok(())
}

#[tokio::test]
async fn owned_dot_bootstrap_defers_to_exchange_and_matches_go()
-> Result<(), Box<dyn Error + Send + Sync>> {
    let oracle = Oracle::build();
    let mut oracle = OracleChild(oracle.spawn());
    let mut oracle_input = oracle.0.stdin.take().ok_or("Go oracle stdin missing")?;
    let mut oracle_output =
        std::io::BufReader::new(oracle.0.stdout.take().ok_or("Go oracle stdout missing")?);
    writeln!(
        oracle_input,
        "{{\"mode\":\"bootstrap_timeout\",\"timeout_millis\":100}}"
    )?;
    let mut go_line = String::new();
    oracle_output.read_line(&mut go_line)?;
    assert_eq!(
        go_line.matches("\"timeout\"").count(),
        10,
        "Go delayed-resolver oracle failed: {go_line}"
    );

    let deadline = Duration::from_millis(100);
    let calls = Arc::new(AtomicU64::new(0));
    let bootstrap = Arc::new(DelayedBootstrap {
        delay: deadline * 4,
        addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        calls: calls.clone(),
    });
    let construction = timeout(
        deadline,
        dot_upstream_with_owned_bootstrap(
            "tls://bootstrap-timeout.invalid",
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
            deadline,
            bootstrap,
        ),
    )
    .await;
    assert!(
        matches!(&construction, Ok(Ok(_))),
        "owned constructor must return without waiting for bootstrap resolution"
    );
    let upstream = match construction {
        Ok(Ok(upstream)) => upstream,
        Ok(Err(error)) => return Err(Box::new(error) as Box<dyn Error + Send + Sync>),
        Err(error) => return Err(Box::new(error) as Box<dyn Error + Send + Sync>),
    };
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    let request = question(0x5202, b"bootstrap-timeout.example.test.", TYPE_A, 0);
    for expected_calls in 1..=2 {
        let started = Instant::now();
        let exchange = timeout(deadline * 5, upstream.exchange(&request)).await?;
        let elapsed = started.elapsed();
        assert!(
            exchange.is_err(),
            "delayed bootstrap should exceed the deadline"
        );
        assert!(
            elapsed < deadline * 3,
            "bootstrap exchange took {elapsed:?} for a {deadline:?} timeout"
        );
        assert_eq!(calls.load(Ordering::Relaxed), expected_calls);
    }
    Ok(())
}

#[tokio::test]
async fn custom_bootstrap_for_domain_upstream_matches_go()
-> Result<(), Box<dyn Error + Send + Sync>> {
    let oracle = Oracle::build();
    let mut oracle = OracleChild(oracle.spawn());
    let mut oracle_input = oracle.0.stdin.take().ok_or("Go oracle stdin missing")?;
    let mut oracle_output =
        std::io::BufReader::new(oracle.0.stdout.take().ok_or("Go oracle stdout missing")?);
    let server = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let address = format!(
        "udp://no-system-dns.invalid:{}",
        server.local_addr()?.port()
    );
    let server_task = std::thread::spawn(move || {
        let mut buf = [0; 4096];
        for _ in 0..2 {
            let (length, peer) = server.recv_from(&mut buf)?;
            let request = Msg::unpack(&buf[..length])?;
            let mut response = Msg::default();
            response.set_reply(&request);
            response.answer.push(Record::new(
                request.question[0].name.clone(),
                TYPE_A,
                60,
                RData::A(Some(Ipv4Addr::new(192, 0, 2, 44))),
            ));
            server.send_to(&response.pack()?, peer)?;
        }
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });

    let request = question(0x5201, b"bootstrap.example.test.", TYPE_A, 0);
    let wire = request.pack()?;
    writeln!(
        oracle_input,
        "{{\"mode\":\"bootstrap\",\"address\":\"{address}\",\"bootstrap\":[\"127.0.0.1\"],\"wire\":\"{}\"}}",
        hex(&wire)
    )?;
    let mut oracle_line = String::new();
    oracle_output.read_line(&mut oracle_line)?;
    let marker = "\"replies\":[\"";
    let start = oracle_line
        .find(marker)
        .ok_or_else(|| format!("Go bootstrap oracle returned {oracle_line}"))?
        + marker.len();
    let end = oracle_line[start..]
        .find('"')
        .ok_or("Go bootstrap response was not terminated")?
        + start;
    let go_reply = &oracle_line[start..end];

    let bootstrap = FixedBootstrap(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let upstream = upstream_from_address_with_bootstrap(
        &address,
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth(),
        DohVersion::Auto,
        DnsCryptTransport::Udp,
        512,
        Duration::from_secs(1),
        &bootstrap,
    )
    .await?;
    let rust_reply = upstream.exchange(&request).await?.pack()?;
    assert_eq!(
        hex(&rust_reply),
        go_reply,
        "custom bootstrap response differs"
    );
    server_task
        .join()
        .map_err(|_| std::io::Error::other("bootstrap DNS stub panicked"))??;
    Ok(())
}

#[test]
fn doh_client_address_matches_go() {
    let oracle = Oracle::build();
    let mut oracle = OracleChild(oracle.spawn());
    let mut input = oracle.0.stdin.take().unwrap();
    let mut output = std::io::BufReader::new(oracle.0.stdout.take().unwrap());
    let trusted = ["127.0.0.0/8", "::1/128", "10.0.0.0/24"];
    let proxy = Proxy::new(Config {
        upstreams: vec![Arc::new(PlainUpstream::udp(LOOPBACK, Duration::ZERO))],
        trusted_proxies: trusted.map(|net| Prefix::parse(net).unwrap()).into(),
        ..Config::default()
    })
    .unwrap();
    let names = [
        "CF-Connecting-IP",
        "True-Client-IP",
        "X-Real-IP",
        "X-Forwarded-For",
    ];
    let values = [
        "",
        "192.0.2.1",
        " 192.0.2.2 ",
        "2001:db8::1",
        "::ffff:192.0.2.3",
        "192.0.2.4, 192.0.2.5",
        " 192.0.2.6 ,x",
        ",192.0.2.7",
        "192.0.2.8:53",
        "[2001:db8::2]",
        "192.0.2.09",
        "unknown",
        "bad, 192.0.2.10",
    ];
    let remotes = [
        "127.0.0.1:5000",
        "[::1]:5000",
        "[::ffff:127.0.0.1]:5000",
        "10.0.0.7:5000",
        "10.0.1.7:5000",
        "192.0.2.200:5000",
    ];
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |bound: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % bound as u64) as usize
    };
    let cases = 3000;
    for _ in 0..cases {
        let mut remote: SocketAddr = remotes[next(remotes.len())].parse().unwrap();
        // Go's server writes an IPv4 peer of a dual-stack socket as IPv4.
        remote.set_ip(remote.ip().to_canonical());
        let mut headers = http::HeaderMap::new();
        let mut args = Vec::new();
        for _ in 0..next(4) {
            let (name, value) = (names[next(names.len())], values[next(values.len())]);
            // Go's server trims these before the handler sees them.
            let value = value.trim_matches(' ');
            let header: http::HeaderName = name.parse().unwrap();
            headers.append(header, value.parse().unwrap());
            args.push(format!("[\"{name}\",\"{value}\"]"));
        }
        writeln!(
            input,
            "{{\"mode\":\"realip\",\"remote\":\"{remote}\",\"trusted\":[\"{}\"],\"headers\":[{}]}}",
            trusted.join("\",\""),
            args.join(",")
        )
        .unwrap();
        let mut got = String::new();
        output.read_line(&mut got).unwrap();
        let ours = proxy.doh_client_address(&headers, remote);
        let expected = format!("\"address\":\"{ours}\"");
        assert!(
            got.contains(&expected),
            "{remote} {args:?}: {ours} != {got}"
        );
    }
}

/// The protocol of a misbehaving server and what it answers.
#[derive(Clone, Copy, Debug)]
enum BadServer {
    /// HTTP/1.1 with this status; the body is a reply changed like this.
    Doh(u16, Reply),
    /// `None` closes after reading the query.
    Dot(Option<Reply>),
    Doq(Option<Reply>),
}

#[derive(Clone, Copy, Debug)]
enum Reply {
    Good,
    OtherId,
    OtherQuestion,
    Empty,
}

fn bad_reply(query: &[u8], reply: Reply) -> Vec<u8> {
    if matches!(reply, Reply::Empty) {
        return Vec::new();
    }
    let mut message = Msg::unpack(query).unwrap();
    message.response = true;
    match reply {
        Reply::OtherId => message.id = message.id.wrapping_add(7),
        Reply::OtherQuestion => message.question[0].name = b"other.test.".to_vec(),
        Reply::Good | Reply::Empty => {}
    }
    message.pack().unwrap()
}

fn stub_tls(alpn: &[u8]) -> rustls::ServerConfig {
    use rustls::pki_types::pem::PemObject as _;
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata");
    let certificates =
        rustls::pki_types::CertificateDer::pem_file_iter(testdata.join("transport-leaf-cert.pem"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    let key =
        rustls::pki_types::PrivateKeyDer::from_pem_file(testdata.join("transport-leaf-key.pem"))
            .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certificates, key)
    .unwrap();
    config.alpn_protocols = vec![alpn.to_vec()];
    config
}

fn client_stub_tls() -> rustls::ClientConfig {
    use rustls::pki_types::pem::PemObject as _;
    let inputs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../app-inputs");
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(
            rustls::pki_types::CertificateDer::pem_file_iter(inputs.join("cert.pem"))
                .unwrap()
                .next()
                .unwrap()
                .unwrap(),
        )
        .unwrap();
    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth()
}

/// Serves `server` on loopback and notes the `authorization` headers.
async fn start_bad_server(
    server: BadServer,
    authorization: Arc<Mutex<Vec<String>>>,
    tasks: &mut JoinSet<()>,
) -> u16 {
    if let BadServer::Doq(reply) = server {
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(stub_tls(b"doq")).unwrap();
        let endpoint =
            quinn::Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(crypto)), LOOPBACK)
                .unwrap();
        let port = endpoint.local_addr().unwrap().port();
        tasks.spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    while let Ok((mut send, mut receive)) = connection.accept_bi().await {
                        let query = receive.read_to_end(65_537).await.unwrap();
                        if let Some(reply) = reply {
                            let packet = bad_reply(&query[2..], reply);
                            let size = u16::try_from(packet.len()).unwrap();
                            send.write_all(&size.to_be_bytes()).await.unwrap();
                            send.write_all(&packet).await.unwrap();
                        }
                        send.finish().unwrap();
                    }
                });
            }
        });
        return port;
    }
    let alpn: &[u8] = if matches!(server, BadServer::Dot(_)) {
        b"dot"
    } else {
        b"http/1.1"
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(stub_tls(alpn)));
    let listener = TcpListener::bind(LOOPBACK).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tasks.spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let authorization = authorization.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    return;
                };
                match server {
                    BadServer::Dot(reply) => {
                        let Ok(length) = stream.read_u16().await else {
                            return;
                        };
                        let mut query = vec![0; usize::from(length)];
                        stream.read_exact(&mut query).await.unwrap();
                        if let Some(reply) = reply {
                            let packet = bad_reply(&query, reply);
                            let size = u16::try_from(packet.len()).unwrap();
                            stream.write_u16(size).await.unwrap();
                            stream.write_all(&packet).await.unwrap();
                        }
                        let _ = stream.shutdown().await;
                    }
                    BadServer::Doh(status, reply) => {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            let Ok(byte) = stream.read_u8().await else {
                                return;
                            };
                            head.push(byte);
                        }
                        let head = String::from_utf8(head).unwrap();
                        for line in head.lines() {
                            if let Some((name, value)) = line.split_once(": ")
                                && name.eq_ignore_ascii_case("authorization")
                            {
                                authorization.lock().unwrap().push(value.to_owned());
                            }
                        }
                        let encoded = head.split("dns=").nth(1).unwrap();
                        let encoded = encoded.split([' ', '&']).next().unwrap();
                        let body = bad_reply(&base64url(encoded), reply);
                        let header = format!(
                            "HTTP/1.1 {status} X\r\nContent-Type: application/dns-message\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        stream.write_all(header.as_bytes()).await.unwrap();
                        stream.write_all(&body).await.unwrap();
                        let _ = stream.shutdown().await;
                    }
                    BadServer::Doq(_) => unreachable!(),
                }
            });
        }
    });
    port
}

fn base64url(text: &str) -> Vec<u8> {
    let (mut value, mut bits, mut output) = (0_u32, 0, Vec::new());
    for byte in text.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            _ => 63,
        };
        value = value << 6 | u32::from(digit);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((value >> bits) as u8);
        }
    }
    output
}

/// The value of the first string that follows `key` in an oracle line.
fn json_string(line: &str, key: &str) -> Option<String> {
    let mut chars = line.split_once(key)?.1.chars();
    let mut value = String::new();
    while let Some(character) = chars.next() {
        match character {
            '"' => return Some(value),
            '\\' => match chars.next()? {
                'n' => value.push('\n'),
                escaped => value.push(escaped),
            },
            character => value.push(character),
        }
    }
    None
}

#[tokio::test]
async fn encrypted_upstream_results_match_go() {
    use std::io::BufRead as _;
    let oracle = Oracle::build();
    let mut oracle = OracleChild(oracle.spawn());
    let mut input = oracle.0.stdin.take().unwrap();
    let mut output = std::io::BufReader::new(oracle.0.stdout.take().unwrap());
    let cases = [
        (BadServer::Doh(500, Reply::Good), ""),
        (BadServer::Doh(500, Reply::Good), "user:p%40ss@"),
        (BadServer::Doh(200, Reply::Good), "user@"),
        (BadServer::Doh(200, Reply::OtherId), ""),
        (BadServer::Doh(200, Reply::OtherQuestion), ""),
        (BadServer::Dot(None), ""),
        (BadServer::Dot(Some(Reply::Good)), ""),
        (BadServer::Dot(Some(Reply::OtherId)), ""),
        (BadServer::Dot(Some(Reply::OtherQuestion)), ""),
        (BadServer::Doq(None), ""),
        (BadServer::Doq(Some(Reply::Empty)), ""),
        (BadServer::Doq(Some(Reply::Good)), ""),
        (BadServer::Doq(Some(Reply::OtherId)), ""),
        (BadServer::Doq(Some(Reply::OtherQuestion)), ""),
    ];
    let mut differences = Vec::new();
    for (server, userinfo) in cases {
        let mut tasks = JoinSet::new();
        let authorization = Arc::new(Mutex::new(Vec::new()));
        let port = start_bad_server(server, authorization.clone(), &mut tasks).await;
        let (scheme, path) = match server {
            BadServer::Doh(..) => ("https", "/dns-query"),
            BadServer::Dot(_) => ("tls", ""),
            BadServer::Doq(_) => ("quic", ""),
        };
        let address = format!("{scheme}://{userinfo}dns.example.com:{port}{path}");
        let request = question(0x4242, b"example.test.", TYPE_A, 0);

        let upstream = agh_dnsproxy::upstream_from_address_with_bootstrap(
            &address,
            client_stub_tls(),
            agh_dnsproxy::DohVersion::Auto,
            agh_dnscrypt::Transport::Udp,
            512,
            Duration::from_secs(2),
            &LocalResolver,
        )
        .await
        .unwrap();
        let rust = match upstream.exchange(&request).await {
            Ok(response) => format!("ok {}", hex(&response.pack().unwrap())),
            Err(error) => format!("err {error}"),
        };
        let rust_authorization = std::mem::take(&mut *authorization.lock().unwrap());

        writeln!(
            input,
            "{{\"mode\":\"exchange\",\"address\":\"{address}\",\"wire\":\"{}\"}}",
            hex(&request.pack().unwrap())
        )
        .unwrap();
        // The stubs run on this thread while Go waits for them.
        let (line, returned) = tokio::task::spawn_blocking(move || {
            let mut line = String::new();
            output.read_line(&mut line).unwrap();
            (line, output)
        })
        .await
        .unwrap();
        output = returned;
        let go = match json_string(&line, "\"err\":\"") {
            Some(error) => format!("err {error}"),
            None => format!("ok {}", json_string(&line, "\"replies\":[\"").unwrap()),
        };
        let go_authorization = std::mem::take(&mut *authorization.lock().unwrap());
        // dnsproxy retries differently often; the credentials must agree.
        if go != rust || go_authorization.first() != rust_authorization.first() {
            differences.push(format!(
                "{server:?} {userinfo}\n  go   {go} {go_authorization:?}\n  rust {rust} {rust_authorization:?}"
            ));
        }
    }
    drop(input);
    assert!(oracle.0.wait().unwrap().success());
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

struct LocalResolver;

impl agh_dnsproxy::BootstrapResolver for LocalResolver {
    fn resolve<'a>(&'a self, _host: &'a str) -> agh_dnsproxy::BootstrapFuture<'a> {
        Box::pin(async { Ok(vec![Ipv4Addr::LOCALHOST.into()]) })
    }
}
