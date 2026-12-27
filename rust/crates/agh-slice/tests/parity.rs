//! Runs `agh-slice` and the Go `goslice` side by side against one stub
//! upstream and compares their replies over UDP, TCP, DoT, and DoH. Replies
//! that filtering decides are also compared with AdGuard Home itself.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use agh_dnsmsg::{
    Msg, RCODE_NAME_ERROR, RCODE_SERVER_FAILURE, RData, Record, Soa, TYPE_A, TYPE_AAAA, TYPE_ANY,
    TYPE_CNAME, TYPE_HTTPS, TYPE_MX, TYPE_PTR, TYPE_SOA, TYPE_TXT,
};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const BLOCKED_TTL: u32 = 10;
const WAIT: Duration = Duration::from_secs(5);
/// How long to wait before deciding that a server will not answer.
const SILENCE: Duration = Duration::from_millis(400);

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("agh-slice-{}-{label}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Server {
    child: Child,
    dns: SocketAddr,
    dot: SocketAddr,
    doh: SocketAddr,
    dir: Dir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A port that is free for TCP and UDP. It comes from below the ephemeral
/// range and is handed out once, so that tests running together cannot get the
/// same one.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    loop {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = 20000 + (std::process::id() as u16 % 100) * 100 + step % 2000;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
            && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
        {
            return port;
        }
    }
}

const LIST: &str = "||blocked.example^\n\
||Mixed.Example^\n\
||allowed.example^\n\
@@||allowed.example^\n\
0.0.0.0 hosts.example\n\
||wild*.example^\n\
/^re[0-9]+\\.example$/\n\
||typed.example^$dnstype=AAAA\n\
127.0.0.2 multi.example\n\
127.0.0.3 multi.example\n\
127.0.0.2 multi.example\n\
::1 multi.example\n\
2001:db8::5 multi.example\n\
10.0.0.1 v4only.example\n\
:: v6only.example\n\
192.0.2.7 alias1.example alias2.example # comment\n\
0.0.0.0 Upper.Example\n\
::ffff:192.0.2.9 mapped.example\n\
bare.example\n\
10.0.0.2 allowed-host.example\n\
@@||allowed-host.example^\n\
10.0.0.3 both.example\n\
||both.example^\n\
10.0.0.4 listed.example\n\
||unlisted.example^\n";

/// An allowlist filter, which outranks every block list.
const ALLOW_LIST: &str = "||listed.example^\n||unlisted.example^\n";

fn start(binary: &Path, label: &str, stub: SocketAddr, cache: bool, filtering: bool) -> Server {
    start_limited(binary, label, stub, cache, filtering, None)
}

/// `ulimit` holds the arguments of the shell built-in, such as `-Sn 128`.
fn start_limited(
    binary: &Path,
    label: &str,
    stub: SocketAddr,
    cache: bool,
    filtering: bool,
    ulimit: Option<&str>,
) -> Server {
    let dir = Dir::new(label);
    std::fs::create_dir_all(dir.0.join("data/filters")).unwrap();
    std::fs::write(dir.0.join("data/filters/1.txt"), LIST).unwrap();
    std::fs::write(dir.0.join("data/filters/3.txt"), ALLOW_LIST).unwrap();
    let (dns, dot, doh, web) = (free_port(), free_port(), free_port(), free_port());
    let inputs = root().join("rust/app-inputs");
    let conf = format!(
        "schema_version: 35\n\
         http: {{address: \"127.0.0.1:{web}\"}}\n\
         users: []\n\
         querylog: {{enabled: false}}\n\
         statistics: {{enabled: false}}\n\
         dns:\n  bind_hosts: [\"127.0.0.1\"]\n  port: {dns}\n  upstream_dns: [\"{stub}\"]\n  \
         cache_enabled: {cache}\n  cache_size: 4194304\n  \
         bootstrap_dns: [\"{stub}\"]\n  use_private_ptr_resolvers: false\n  ratelimit: 0\n\
         tls:\n  enabled: true\n  server_name: dns.example.com\n  port_dns_over_quic: 0\n  port_https: {doh}\n  port_dns_over_tls: {dot}\n  \
         certificate_path: {cert}\n  private_key_path: {key}\n\
         filters: [{{enabled: true, url: \"https://example.org/1.txt\", name: l1, id: 1}}, \
         {{enabled: false, url: \"https://example.org/2.txt\", name: l2, id: 2}}]\n\
         whitelist_filters: [{{enabled: true, url: \"https://example.org/3.txt\", name: a3, id: 3}}]\n\
         filtering: {{protection_enabled: true, filtering_enabled: {filtering}, blocking_mode: default, \
         filters_update_interval: 0, blocked_response_ttl: {BLOCKED_TTL}}}\n",
        cert = inputs.join("cert.pem").display(),
        key = inputs.join("key.pem").display(),
    );
    let path = dir.0.join("AdGuardHome.yaml");
    std::fs::write(&path, conf).unwrap();
    let mut command = match ulimit {
        None => Command::new(binary),
        Some(limit) => {
            let mut shell = Command::new("sh");
            shell
                .arg("-c")
                .arg(format!("ulimit {limit} && exec \"$0\" \"$@\""))
                .arg(binary);
            shell
        }
    };
    let child = command
        .arg("-c")
        .arg(&path)
        .arg("-w")
        .arg(&dir.0)
        .args(["--no-check-update", "--no-permcheck"])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let at = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut server = Server {
        child,
        dns: at(dns),
        dot: at(dot),
        doh: at(doh),
        dir,
    };
    let started = Instant::now();
    for addr in [server.dns, server.dot, server.doh] {
        while std::net::TcpStream::connect(addr).is_err() {
            assert!(
                server.child.try_wait().unwrap().is_none() && started.elapsed() < WAIT,
                "{label} did not start in {}",
                server.dir.0.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    server
}

fn goslice(dir: &Dir) -> PathBuf {
    let out = dir.0.join("goslice");
    let status = Command::new("go")
        .args(["build", "-o"])
        .arg(&out)
        .arg("./rust/oracle/goslice")
        .current_dir(root())
        .status()
        .unwrap();
    assert!(status.success(), "go build of goslice failed");
    out
}

fn stub_reply(request: &Msg, udp: bool) -> Msg {
    let q = &request.question[0];
    let name = q.name.to_ascii_lowercase();
    let mut reply = Msg::default();
    reply.set_reply(request);
    reply.recursion_available = true;
    reply.authoritative = true;
    reply.authenticated_data = true;
    let record = |rtype, data| Record::new(q.name.clone(), rtype, 3600, data);
    if name.starts_with(b"nx.") {
        reply.rcode = RCODE_NAME_ERROR;
        reply.ns.push(record(
            TYPE_SOA,
            RData::Soa(Box::new(Soa {
                ns: b"ns.example.".to_vec(),
                mbox: b"root.example.".to_vec(),
                serial: 1,
                refresh: 2,
                retry: 3,
                expire: 4,
                minttl: 5,
            })),
        ));
        return reply;
    }
    if name.starts_with(b"fail.") {
        reply.rcode = RCODE_SERVER_FAILURE;
        return reply;
    }
    if name.starts_with(b"tc.") && udp {
        reply.truncated = true;
        return reply;
    }
    let count = if name.starts_with(b"big.") { 100 } else { 1 };
    if name.starts_with(b"cname.") {
        reply.answer.push(record(
            TYPE_CNAME,
            RData::Cname(b"target.example.".to_vec()),
        ));
    }
    for i in 0..count {
        match q.qtype {
            TYPE_A => reply
                .answer
                .push(record(TYPE_A, RData::A(Some(Ipv4Addr::new(192, 0, 2, i))))),
            TYPE_AAAA => reply.answer.push(record(
                TYPE_AAAA,
                RData::Aaaa(Some(Ipv6Addr::new(
                    0x2001,
                    0xdb8,
                    0,
                    0,
                    0,
                    0,
                    0,
                    u16::from(i),
                ))),
            )),
            _ => {}
        }
    }
    reply
}

async fn stub() -> SocketAddr {
    // Another process can take the port between choosing and binding it.
    let (addr, udp, tcp) = loop {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        if let (Ok(udp), Ok(tcp)) = (UdpSocket::bind(addr).await, TcpListener::bind(addr).await) {
            break (addr, udp, tcp);
        }
    };
    tokio::spawn(async move {
        let mut buf = vec![0; 65535];
        loop {
            let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
            let reply = stub_reply(&Msg::unpack(&buf[..n]).unwrap(), true);
            udp.send_to(&reply.pack().unwrap(), peer).await.unwrap();
        }
    });
    tokio::spawn(async move {
        loop {
            let (mut conn, _) = tcp.accept().await.unwrap();
            tokio::spawn(async move {
                while let Some(packet) = read_frame(&mut conn).await {
                    let reply = stub_reply(&Msg::unpack(&packet).unwrap(), false);
                    write_frame(&mut conn, &reply.pack().unwrap()).await;
                }
            });
        }
    });
    addr
}

async fn read_frame(conn: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<Vec<u8>> {
    let n = conn.read_u16().await.ok()?;
    let mut buf = vec![0; usize::from(n)];
    conn.read_exact(&mut buf).await.ok()?;
    Some(buf)
}

async fn write_frame(conn: &mut (impl tokio::io::AsyncWrite + Unpin), packet: &[u8]) {
    let mut frame = (packet.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(packet);
    conn.write_all(&frame).await.unwrap();
    conn.flush().await.unwrap();
}

/// The test certificate is its own CA, which webpki refuses for a server.
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

async fn tls(
    addr: SocketAddr,
    alpn: &[&str],
    version: &'static rustls::SupportedProtocolVersion,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    // A listener that stopped accepting must fail the test, not hang it.
    timeout(WAIT, async {
        let tcp = TcpStream::connect(addr).await?;
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("dns.example.com").unwrap(), tcp)
            .await
    })
    .await?
}

/// Cached replies count the TTL down, so two servers may differ by a second.
fn normalize(wire: &[u8]) -> String {
    let Ok(mut msg) = Msg::unpack(wire) else {
        return format!("unparsable {wire:02x?}");
    };
    for record in msg.answer.iter_mut().chain(&mut msg.ns) {
        if record.ttl > 3500 {
            record.ttl = 3600;
        }
    }
    // The length also shows whether name compression was used.
    format!("len={} {msg:?}", wire.len())
}

fn query(id: u16, name: &str, qtype: u16) -> Msg {
    let mut msg = Msg::default();
    msg.set_question(name.as_bytes().to_vec(), qtype);
    msg.id = id;
    msg
}

fn cases() -> Vec<(&'static str, Vec<u8>)> {
    let mut cases = Vec::new();
    let mut id = 100;
    let mut add = |label: &'static str, mut msg: Msg| {
        id += 1;
        msg.id = id;
        cases.push((label, msg.pack().unwrap()));
    };
    for (label, name, qtype) in [
        ("miss", "one.example.", TYPE_A),
        ("hit", "one.example.", TYPE_A),
        ("hit upper case", "ONE.Example.", TYPE_A),
        ("aaaa", "one.example.", TYPE_AAAA),
        ("txt empty", "one.example.", TYPE_TXT),
        ("blocked a", "blocked.example.", TYPE_A),
        ("blocked sub", "a.b.blocked.example.", TYPE_A),
        ("blocked aaaa", "blocked.example.", TYPE_AAAA),
        ("blocked mx", "blocked.example.", TYPE_MX),
        ("blocked https", "blocked.example.", TYPE_HTTPS),
        ("blocked any", "blocked.example.", TYPE_ANY),
        ("blocked upper", "BLOCKED.Example.", TYPE_A),
        ("blocked mixed rule", "mixed.example.", TYPE_A),
        ("blocked wildcard", "wildcard.example.", TYPE_A),
        ("blocked regexp", "re42.example.", TYPE_A),
        ("dnstype other", "typed.example.", TYPE_A),
        ("dnstype match", "typed.example.", TYPE_AAAA),
        ("allowlisted", "allowed.example.", TYPE_A),
        ("root", ".", TYPE_A),
        ("nxdomain", "nx.example.", TYPE_A),
        ("nxdomain hit", "nx.example.", TYPE_A),
        ("servfail", "fail.example.", TYPE_A),
        ("cname", "cname.example.", TYPE_A),
        ("truncated upstream", "tc.example.", TYPE_A),
        ("big", "big.example.", TYPE_A),
        ("big hit", "big.example.", TYPE_A),
        ("any", "two.example.", TYPE_ANY),
        ("private ptr", "1.0.0.127.in-addr.arpa.", TYPE_PTR),
    ] {
        add(label, query(0, name, qtype));
    }
    for (label, name) in [
        ("edns", "edns.example."),
        ("edns blocked", "blocked.example."),
    ] {
        let mut msg = query(0, name, TYPE_A);
        msg.set_edns0(1232, false);
        add(label, msg.clone());
        add(label, msg);
        let mut msg = query(0, name, TYPE_A);
        msg.set_edns0(4096, true);
        add(label, msg);
    }
    let mut big = query(0, "big.example.", TYPE_A);
    big.set_edns0(1232, false);
    add("big edns", big);
    let mut msg = query(0, "flags.example.", TYPE_A);
    msg.recursion_desired = false;
    msg.checking_disabled = true;
    add("cd", msg.clone());
    msg.checking_disabled = false;
    msg.authenticated_data = true;
    add("ad", msg);
    let mut msg = query(0, "blocked.example.", TYPE_A);
    msg.recursion_desired = true;
    msg.checking_disabled = true;
    add("blocked rd cd", msg);
    let mut msg = query(0, "one.example.", TYPE_A);
    msg.question.push(msg.question[0].clone());
    add("two questions", msg);
    let mut msg = query(0, "one.example.", TYPE_A);
    msg.question.clear();
    add("no question", msg);
    let mut msg = query(0, "one.example.", TYPE_A);
    msg.response = true;
    add("response bit", msg);
    cases.push(("short garbage", vec![1, 2, 3]));
    cases.push(("bad body", vec![0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xff]));
    cases
}

/// Questions whose answer the filter rules decide or must leave alone.
fn filtered_cases() -> Vec<(String, Vec<u8>)> {
    let names = [
        "hosts.example.",
        "sub.hosts.example.",
        "multi.example.",
        "MuLtI.Example.",
        "v4only.example.",
        "v6only.example.",
        "alias1.example.",
        "alias2.example.",
        "upper.example.",
        "mapped.example.",
        "bare.example.",
        "allowed-host.example.",
        "both.example.",
        "listed.example.",
        "unlisted.example.",
        "blocked.example.",
        "a.blocked.example.",
        "allowed.example.",
        "typed.example.",
        "wildcard.example.",
        "re7.example.",
        "plain.example.",
    ];
    let types = [
        TYPE_A, TYPE_AAAA, TYPE_HTTPS, TYPE_MX, TYPE_TXT, TYPE_CNAME, TYPE_SOA, TYPE_PTR,
    ];
    let mut cases = Vec::new();
    for name in names {
        for qtype in types {
            let mut msg = query(cases.len() as u16 + 1, name, qtype);
            cases.push((format!("{name} {qtype}"), msg.pack().unwrap()));
            msg.set_edns0(1232, qtype % 2 == 0);
            msg.checking_disabled = true;
            cases.push((format!("{name} {qtype} edns"), msg.pack().unwrap()));
        }
    }
    cases
}

async fn over_udp(server: &Server, packet: &[u8]) -> Option<String> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(server.dns).await.unwrap();
    socket.send(packet).await.unwrap();
    let mut buf = vec![0; 65535];
    let n = timeout(SILENCE, socket.recv(&mut buf)).await.ok()?.unwrap();
    Some(normalize(&buf[..n]))
}

/// The reply, or how the connection ended without one.
async fn over_stream(
    conn: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    packet: &[u8],
) -> String {
    write_frame(conn, packet).await;
    match timeout(SILENCE, read_frame(conn)).await {
        Ok(Some(reply)) => normalize(&reply),
        Ok(None) => "closed".into(),
        Err(_) => "silent".into(),
    }
}

async fn compare_transports(rust: &Server, go: &Server) -> Vec<String> {
    let mut diffs = Vec::new();
    let mut check = |what: String, a: Option<String>, b: Option<String>| {
        if a != b {
            diffs.push(format!("{what}:\n  rust: {a:?}\n  go:   {b:?}"));
        }
    };
    for (label, packet) in cases() {
        check(
            format!("udp {label}"),
            over_udp(rust, &packet).await,
            over_udp(go, &packet).await,
        );
        let mut a = TcpStream::connect(rust.dns).await.unwrap();
        let mut b = TcpStream::connect(go.dns).await.unwrap();
        check(
            format!("tcp {label}"),
            Some(over_stream(&mut a, &packet).await),
            Some(over_stream(&mut b, &packet).await),
        );
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let mut a = tls(rust.dot, &[], version).await.unwrap();
            let mut b = tls(go.dot, &[], version).await.unwrap();
            check(
                format!("dot {label}"),
                Some(over_stream(&mut a, &packet).await),
                Some(over_stream(&mut b, &packet).await),
            );
        }
    }
    // Several queries on one connection, written before any reply is read.
    let mut a = TcpStream::connect(rust.dns).await.unwrap();
    let mut b = TcpStream::connect(go.dns).await.unwrap();
    let names = ["one.example.", "blocked.example.", "new.example."];
    for conn in [&mut a, &mut b] {
        for (i, name) in names.iter().enumerate() {
            write_frame(conn, &query(i as u16, name, TYPE_A).pack().unwrap()).await;
        }
    }
    for name in names {
        let a = read_frame(&mut a).await.map(|r| normalize(&r));
        let b = read_frame(&mut b).await.map(|r| normalize(&r));
        check(format!("pipelined {name}"), a, b);
    }
    diffs
}

/// Status, the headers that matter to a DoH client, and the body.
async fn http(
    server: &Server,
    h2: bool,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> String {
    let alpn = if h2 { "h2" } else { "http/1.1" };
    let stream = tls(server.doh, &[alpn], &rustls::version::TLS13)
        .await
        .unwrap();
    assert_eq!(stream.get_ref().1.alpn_protocol(), Some(alpn.as_bytes()));
    let io = TokioIo::new(stream);
    let uri = if h2 {
        format!("https://dns.example.com{path}")
    } else {
        path.to_owned()
    };
    let mut request = http::Request::builder().method(method).uri(uri);
    if !h2 {
        request = request.header("host", "dns.example.com");
    }
    if let Some(value) = content_type {
        request = request.header("content-type", value);
    }
    let request = request.body(Full::new(Bytes::from(body))).unwrap();
    let response = if h2 {
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .unwrap();
        tokio::spawn(conn);
        sender.send_request(request).await.unwrap()
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(conn);
        sender.send_request(request).await.unwrap()
    };
    let status = response.status().as_u16();
    let mut headers: Vec<_> = response
        .headers()
        .iter()
        .filter(|(name, _)| *name != "date")
        .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap()))
        .collect();
    headers.sort();
    let content_type = response
        .headers()
        .get("content-type")
        .map(|v| v.to_str().unwrap().to_owned());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body = if content_type.as_deref() == Some("application/dns-message") {
        normalize(&body)
    } else {
        String::from_utf8_lossy(&body).into_owned()
    };
    format!("{status} {headers:?} {body}")
}

/// Every byte of `text` as a percent escape.
fn percent(text: &str) -> String {
    text.bytes().map(|b| format!("%{b:02X}")).collect()
}

fn base64url(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut word = 0_u32;
        for (i, b) in chunk.iter().enumerate() {
            word |= u32::from(*b) << (16 - 8 * i);
        }
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(word >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

async fn compare_https(rust: &Server, go: &Server) -> Vec<String> {
    const DNS: Option<&str> = Some("application/dns-message");
    let mut diffs = Vec::new();
    for h2 in [false, true] {
        let mut requests = Vec::new();
        for (label, packet) in cases() {
            requests.push((
                format!("post {label}"),
                "POST",
                "/dns-query".to_owned(),
                DNS,
                packet.clone(),
            ));
            requests.push((
                format!("get {label}"),
                "GET",
                format!("/dns-query?dns={}", base64url(&packet)),
                None,
                Vec::new(),
            ));
        }
        let packet = query(1, "one.example.", TYPE_A).pack().unwrap();
        for (label, method, path, content_type, body) in [
            ("root", "POST", "/", DNS, packet.clone()),
            ("other path", "POST", "/other", DNS, packet.clone()),
            (
                "wrong type",
                "POST",
                "/dns-query",
                Some("text/plain"),
                packet.clone(),
            ),
            ("no type", "POST", "/dns-query", None, packet.clone()),
            ("empty body", "POST", "/dns-query", DNS, Vec::new()),
            ("no param", "GET", "/dns-query", None, Vec::new()),
            ("bad base64", "GET", "/dns-query?dns=%%%", None, Vec::new()),
            (
                "padded base64",
                "GET",
                "/dns-query?dns=AAAA====",
                None,
                Vec::new(),
            ),
            ("put", "PUT", "/dns-query", DNS, packet.clone()),
            ("head", "HEAD", "/dns-query", None, Vec::new()),
            ("oversized", "POST", "/dns-query", DNS, vec![0; 70_000]),
        ] {
            requests.push((
                label.to_owned(),
                method,
                path.to_owned(),
                content_type,
                body,
            ));
        }
        let coded = base64url(&packet);
        let (first, rest) = coded.split_at(1);
        for (label, query) in [
            ("escaped value", format!("dns={}{rest}", percent(first))),
            ("escaped whole value", format!("dns={}", percent(&coded))),
            ("escaped key", format!("%64ns={coded}")),
            (
                "lower case escape",
                format!("dns=%{:02x}{rest}", first.as_bytes()[0]),
            ),
            ("plus is a space", format!("dns=+{coded}")),
            ("escaped newline", format!("dns={coded}%0A")),
            ("bad escape elsewhere", format!("x=%zz&dns={coded}")),
            ("bad escape first", format!("dns=%zz&dns={coded}")),
            ("first key wins", format!("dns={coded}&dns=AAAA")),
            ("empty first key", format!("dns=&dns={coded}")),
            ("semicolon pair", format!("a=1;b&dns={coded}")),
            ("semicolon value", format!("dns={coded};x")),
            ("key alone", format!("dns&dns={coded}")),
            ("equals in value", format!("dns={coded}=")),
        ] {
            requests.push((
                format!("get {label}"),
                "GET",
                format!("/dns-query?{query}"),
                None,
                Vec::new(),
            ));
        }
        for (label, method, path, content_type, body) in requests {
            let a = http(rust, h2, method, &path, content_type, body.clone()).await;
            let b = http(go, h2, method, &path, content_type, body).await;
            if a != b {
                diffs.push(format!("h2={h2} {label}:\n  rust: {a}\n  go:   {b}"));
            }
        }
    }
    diffs
}

#[tokio::test(flavor = "multi_thread")]
async fn same_replies_as_goslice() {
    let work = Dir::new("work");
    let go = goslice(&work);
    let rust = PathBuf::from(env!("CARGO_BIN_EXE_agh-slice"));
    let upstream = stub().await;
    let mut diffs = Vec::new();
    for (cache, filtering) in [(true, true), (false, true), (true, false)] {
        let rust = start(&rust, "rust", upstream, cache, filtering);
        let go = start(&go, "go", upstream, cache, filtering);
        let mut found = compare_transports(&rust, &go).await;
        found.extend(compare_https(&rust, &go).await);
        diffs.extend(
            found
                .into_iter()
                .map(|d| format!("cache={cache} filtering={filtering} {d}")),
        );
    }
    assert!(
        diffs.is_empty(),
        "{} differences:\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}

/// The AdGuard Home binary that the coordinator builds.
fn agh_go() -> PathBuf {
    let paths = ["bin/agh-go", "../../bin/agh-go"];
    paths
        .iter()
        .map(|path| root().join(path))
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("build bin/agh-go first, see rust/HANDOFF.md"))
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_as_adguard_home() {
    compare_filtered(&agh_go()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_as_goslice() {
    let work = Dir::new("filter-work");
    compare_filtered(&goslice(&work)).await;
}

/// Compares what the filter rules decide with a Go server.
async fn compare_filtered(other: &Path) {
    let upstream = stub().await;
    for filtering in [true, false] {
        let name = other.file_name().unwrap().to_str().unwrap();
        let go = start(other, &format!("other-{name}"), upstream, false, filtering);
        let rust = start(
            Path::new(env!("CARGO_BIN_EXE_agh-slice")),
            &format!("filter-rust-{name}"),
            upstream,
            false,
            filtering,
        );
        let tls13 = &rustls::version::TLS13;
        let mut dot_go = tls(go.dot, &[], tls13).await.unwrap();
        let mut dot_rust = tls(rust.dot, &[], tls13).await.unwrap();
        let mut diffs = Vec::new();
        for (label, packet) in filtered_cases() {
            // Forwarded replies differ in how AdGuard Home sets up its proxy
            // (DNSSEC, EDNS), which is not what this test is about.
            let replies = [
                (
                    "udp",
                    over_udp(&rust, &packet).await.unwrap(),
                    over_udp(&go, &packet).await.unwrap(),
                ),
                (
                    "dot",
                    over_stream(&mut dot_rust, &packet).await,
                    over_stream(&mut dot_go, &packet).await,
                ),
            ];
            for (transport, a, b) in replies {
                let forwarded = |reply: &str| reply.contains("ttl: 3600,");

                if a != b && !(forwarded(&a) && forwarded(&b)) {
                    diffs.push(format!("{transport} {label}:\n  rust: {a}\n  go:   {b}"));
                }
            }
        }
        assert!(
            diffs.is_empty(),
            "filtering={filtering}: {} differences:\n{}",
            diffs.len(),
            diffs.join("\n")
        );
    }
}

/// Neither server may stop answering after hostile input.
#[tokio::test(flavor = "multi_thread")]
async fn survives_hostile_connections() {
    let upstream = stub().await;
    let server = start(
        Path::new(env!("CARGO_BIN_EXE_agh-slice")),
        "hostile",
        upstream,
        true,
        true,
    );
    for addr in [server.dns, server.dot, server.doh] {
        for junk in [
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            b"\xff\xff\x00",
            b"\x16\x03\x01\xff\xff",
            b"",
        ] {
            let mut conn = TcpStream::connect(addr).await.unwrap();
            let _ = conn.write_all(junk).await;
        }
    }
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for i in 0..2000_u32 {
        let junk: Vec<u8> = (0..i % 40)
            .map(|j| (i.wrapping_mul(2_654_435_761) >> (j % 24)) as u8)
            .collect();
        socket.send_to(&junk, server.dns).await.unwrap();
    }
    let packet = query(7, "blocked.example.", TYPE_A).pack().unwrap();
    assert!(over_udp(&server, &packet).await.is_some());
    let mut tcp = TcpStream::connect(server.dns).await.unwrap();
    assert!(over_stream(&mut tcp, &packet).await.starts_with("len="));
    let mut dot = tls(server.dot, &["dot"], &rustls::version::TLS13)
        .await
        .unwrap();
    assert!(over_stream(&mut dot, &packet).await.starts_with("len="));
    let reply = http(
        &server,
        true,
        "POST",
        "/dns-query",
        Some("application/dns-message"),
        packet,
    )
    .await;
    assert!(reply.starts_with("200 "), "{reply}");
}

/// Waits for the server to end a connection that the client leaves idle.
/// Returns after how many seconds, or nothing if it is still open at the end.
async fn closed_after(mut conn: impl tokio::io::AsyncRead + Unpin) -> Option<u64> {
    let started = Instant::now();
    let mut buf = [0; 512];
    timeout(Duration::from_secs(14), async {
        while matches!(conn.read(&mut buf).await, Ok(n) if n > 0) {}
    })
    .await
    .ok()?;
    Some(started.elapsed().as_secs_f64().round() as u64)
}

async fn idle_timeouts(server: &Server) -> Vec<(&'static str, Option<u64>)> {
    let tls13 = &rustls::version::TLS13;
    let tcp = TcpStream::connect(server.dns).await.unwrap();
    let mut used = TcpStream::connect(server.dns).await.unwrap();
    over_stream(&mut used, &query(1, "one.example.", TYPE_A).pack().unwrap()).await;
    let no_handshake = TcpStream::connect(server.dot).await.unwrap();
    let dot = tls(server.dot, &[], tls13).await.unwrap();
    let no_hello = TcpStream::connect(server.doh).await.unwrap();
    let h1 = tls(server.doh, &["http/1.1"], tls13).await.unwrap();
    let h2 = tls(server.doh, &["h2"], tls13).await.unwrap();
    let mut preface = tls(server.doh, &["h2"], tls13).await.unwrap();
    preface
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    preface.flush().await.unwrap();
    let mut settings = tls(server.doh, &["h2"], tls13).await.unwrap();
    settings.write_all(H2_HELLO).await.unwrap();
    settings.flush().await.unwrap();
    let (a, b, c, d, e, f, g, h, i) = tokio::join!(
        closed_after(tcp),
        closed_after(used),
        closed_after(no_handshake),
        closed_after(dot),
        closed_after(no_hello),
        closed_after(h1),
        closed_after(h2),
        closed_after(preface),
        closed_after(settings),
    );
    vec![
        ("tcp silent", a),
        ("tcp after a query", b),
        ("dot without handshake", c),
        ("dot silent", d),
        ("doh without handshake", e),
        ("doh h1 silent", f),
        ("doh h2 silent", g),
        ("doh h2 preface only", h),
        ("doh h2 idle", i),
    ]
}

/// The client preface and an empty SETTINGS frame.
const H2_HELLO: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";

#[tokio::test(flavor = "multi_thread")]
async fn same_idle_timeouts_as_goslice() {
    let work = Dir::new("idle-work");
    let go = goslice(&work);
    let upstream = stub().await;
    let go = start(&go, "idle-go", upstream, true, true);
    let rust = start(
        Path::new(env!("CARGO_BIN_EXE_agh-slice")),
        "idle-rust",
        upstream,
        true,
        true,
    );
    let (rust, go) = tokio::join!(idle_timeouts(&rust), idle_timeouts(&go));
    assert_eq!(rust, go);
}

async fn answers_tcp(server: &Server) -> bool {
    let packet = query(9, "blocked.example.", TYPE_A).pack().unwrap();
    let mut conn = TcpStream::connect(server.dns).await.unwrap();
    over_stream(&mut conn, &packet).await.starts_with("len=")
}

/// A low soft limit is raised to the hard one, as the Go runtime does.
#[tokio::test(flavor = "multi_thread")]
async fn raises_the_descriptor_limit() {
    let upstream = stub().await;
    let server = start_limited(
        Path::new(env!("CARGO_BIN_EXE_agh-slice")),
        "soft",
        upstream,
        true,
        true,
        Some("-Sn 128"),
    );
    let mut idle = Vec::new();
    for _ in 0..150 {
        let mut conn = tls(server.doh, &["h2"], &rustls::version::TLS13)
            .await
            .unwrap();
        conn.write_all(H2_HELLO).await.unwrap();
        conn.flush().await.unwrap();
        idle.push(conn);
    }
    assert!(answers_tcp(&server).await);
}

/// Running out of descriptors must not end a listener.
#[tokio::test(flavor = "multi_thread")]
async fn accepts_again_after_running_out_of_descriptors() {
    let upstream = stub().await;
    let server = start_limited(
        Path::new(env!("CARGO_BIN_EXE_agh-slice")),
        "hard",
        upstream,
        true,
        true,
        Some("-n 96"),
    );
    let packet = query(9, "blocked.example.", TYPE_A).pack().unwrap();
    for port in [server.dns, server.dot] {
        let mut idle = Vec::new();
        for _ in 0..120 {
            idle.push(TcpStream::connect(port).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(idle);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(answers_tcp(&server).await, "tcp");
    let mut dot = tls(server.dot, &[], &rustls::version::TLS13).await.unwrap();
    assert!(
        over_stream(&mut dot, &packet).await.starts_with("len="),
        "dot"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stops_with_connections_open() {
    let upstream = stub().await;
    let mut server = start(
        Path::new(env!("CARGO_BIN_EXE_agh-slice")),
        "stop",
        upstream,
        true,
        true,
    );
    let tls13 = &rustls::version::TLS13;
    let _tcp = TcpStream::connect(server.dns).await.unwrap();
    let _dot = tls(server.dot, &[], tls13).await.unwrap();
    let mut h2 = tls(server.doh, &["h2"], tls13).await.unwrap();
    h2.write_all(H2_HELLO).await.unwrap();
    h2.flush().await.unwrap();
    let status = Command::new("kill")
        .arg(server.child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success());
    let started = Instant::now();
    loop {
        if let Some(status) = server.child.try_wait().unwrap() {
            assert!(status.success(), "{status}");
            break;
        }
        assert!(started.elapsed() < WAIT, "still running");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
