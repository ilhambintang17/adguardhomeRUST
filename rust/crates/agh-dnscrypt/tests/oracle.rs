//! Exercises the Go DNSCrypt client and server on loopback and compares parser outputs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    fmt::Write as _,
    io::{BufRead, BufReader, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use agh_dnscrypt::{
    Certificate, Client, Construction, Resolver, ResolverConfig, Stamp, StampProtocol, Transport,
};
use agh_dnsmsg::{Msg, RData, Record, TYPE_A};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use x25519_dalek::{PublicKey, StaticSecret};

const PROVIDER: &str = "2.dnscrypt-cert.example.test";
const ADDRESS: &str = "127.0.0.1:5443";
const TIMEOUT: Duration = Duration::from_secs(1);

struct Oracle {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Oracle {
    fn start() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let binary = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("dnscrypt-oracle-{}-{n}", std::process::id()));
        let status = Command::new("go")
            .current_dir(root)
            .arg("build")
            .arg("-o")
            .arg(&binary)
            .arg("./rust/oracle/dnscrypt")
            .status()
            .unwrap();
        assert!(status.success());
        let child = Command::new(&binary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn();
        std::fs::remove_file(binary).unwrap();
        let mut child = child.unwrap();
        Self {
            input: child.stdin.take(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    fn request(&mut self, value: Value) -> Value {
        let input = self.input.as_mut().unwrap();
        writeln!(input, "{value}").unwrap();
        let mut line = String::new();
        assert_ne!(
            self.output.read_line(&mut line).unwrap(),
            0,
            "oracle closed stdin, last request {value}"
        );
        serde_json::from_str(&line).unwrap()
    }

    fn ok(&mut self, value: Value) -> Value {
        let res = self.request(value);
        assert!(res.get("err").is_none(), "{res}");
        res["ok"].clone()
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        drop(self.input.take());
        self.child.wait().unwrap();
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            write!(&mut out, "{b:02x}").unwrap();
            out
        })
}

fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|chunk| u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap())
        .collect()
}

fn stamp_result(input: &str) -> Value {
    match Stamp::decode(input) {
        Ok(s) => json!({"ok": {
            "address": hex(&s.address), "provider": hex(&s.provider), "key": hex(&s.public_key),
            "hashes": s.hashes.iter().map(|h| hex(h)).collect::<Vec<_>>(), "path": hex(&s.path),
            "properties": s.properties, "protocol": s.protocol as u8, "encoded": s.encode()
        }}),
        Err(e) => json!({"err": e.to_string()}),
    }
}

fn check_stamp(go: &mut Oracle, input: &str) {
    let want = go.request(json!({"op": "parse_stamp", "stamp": input}));
    assert_eq!(stamp_result(input), want, "stamp {input:?}");
}

fn check_cert(go: &mut Oracle, bytes: &[u8]) {
    let input = hex(bytes);
    let want = go.request(json!({"op": "parse_certificate", "certificate": input}));
    let got = match Certificate::decode(bytes) {
        Ok(c) => json!({"ok": hex(&c.encode())}),
        Err(e) => json!({"err": e.to_string()}),
    };
    assert_eq!(got, want, "certificate {input}");
}

#[test]
fn generated_resolver_stamp_matches_go_fields() {
    let mut go = Oracle::start();
    let fixture = go.ok(json!({"op": "serve", "transport": "udp", "construction": 1}));
    let address = fixture["address"].as_str().unwrap();
    let signing_seed = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32,
    ];
    let config = ResolverConfig::from_signing_seed(
        PROVIDER,
        signing_seed,
        Construction::XSalsa20Poly1305,
        Duration::from_secs(3600),
    )
    .unwrap();
    let stamp = config.create_stamp(address).encode();

    assert_eq!(stamp, fixture["stamp"].as_str().unwrap());
    check_stamp(&mut go, &stamp);
}

#[test]
fn synthetic_certificate_fixed_fields_match_go_wire_offsets() {
    let mut wire = vec![0; 124];
    wire[..4].copy_from_slice(b"DNSC");
    wire[4..6].copy_from_slice(&(Construction::XSalsa20Poly1305 as u16).to_be_bytes());
    for (index, byte) in wire[8..104].iter_mut().enumerate() {
        *byte = u8::try_from(index + 8).unwrap();
    }
    wire[104..112].copy_from_slice(b"test-onl");
    wire[112..116].copy_from_slice(&1_574_811_744_u32.to_be_bytes());
    wire[116..120].copy_from_slice(&1_574_811_744_u32.to_be_bytes());
    wire[120..124].copy_from_slice(&1_606_347_744_u32.to_be_bytes());

    let certificate = Certificate::decode(&wire).unwrap();
    assert_eq!(certificate.construction, Construction::XSalsa20Poly1305);
    assert_eq!(certificate.serial, 1_574_811_744);
    assert_eq!(certificate.not_before, 1_574_811_744);
    assert_eq!(certificate.not_after, 1_606_347_744);
    check_cert(&mut Oracle::start(), &wire);
}

#[tokio::test]
async fn ipv6_udp_certificate_source_matches_go() {
    let mut go = Oracle::start();
    let config = ResolverConfig::from_signing_seed(
        PROVIDER,
        [0x23; 32],
        Construction::XSalsa20Poly1305,
        Duration::from_secs(3600),
    )
    .unwrap();
    let certificate = config.new_certificate().unwrap();
    let go_address: SocketAddr = go
        .ok(json!({
            "op": "serve_shared",
            "transport": "udp",
            "certificate": hex(&certificate.encode()),
            "secret": hex(&config.resolver_secret),
            "bind_address": "[::]:0"
        }))
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(go_address.ip().is_ipv6());
    assert!(go_address.ip().is_unspecified());
    assert!(go_address.port() >= 1024);
    let go_target = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), go_address.port());

    let rust_server = Resolver::new(PROVIDER, certificate, config.resolver_secret)
        .unwrap()
        .start("[::]:0".parse().unwrap(), Transport::Udp, |_, _| async {
            Ok(None)
        })
        .await
        .unwrap();
    let rust_address = rust_server.local_addr();
    assert!(rust_address.ip().is_ipv6());
    assert!(rust_address.ip().is_unspecified());
    assert!(rust_address.port() >= 1024);
    let rust_target = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rust_address.port());

    let mut query = Msg::default();
    query.set_question(format!("{PROVIDER}.").into_bytes(), agh_dnsmsg::TYPE_TXT);
    query.id = 0x4d31;
    let wire = query.pack().unwrap();
    let socket = UdpSocket::bind("[::1]:0").await.unwrap();
    let mut replies = Vec::new();
    for target in [go_target, rust_target] {
        socket.send_to(&wire, target).await.unwrap();
        let mut response = [0; 2048];
        let (size, source) = tokio::time::timeout(TIMEOUT, socket.recv_from(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, target, "reply source for {target}");
        let message = Msg::unpack(&response[..size]).unwrap();
        assert_eq!(message.id, query.id);
        assert_eq!(message.question, query.question);
        assert_eq!(message.answer.len(), 1);
        replies.push(response[..size].to_vec());
    }
    assert_eq!(
        replies[0], replies[1],
        "Go and Rust IPv6 UDP handshake wire"
    );

    rust_server.shutdown().await.unwrap();
}

#[tokio::test]
async fn refused_certificate_fetch_matches_go() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut wire = vec![0; 4096];
        loop {
            let Ok((size, peer)) = socket.recv_from(&mut wire).await else {
                return;
            };
            let Ok(query) = Msg::unpack(&wire[..size]) else {
                continue;
            };
            let mut response = Msg::default();
            response.set_reply(&query);
            response.rcode = 5;
            let Ok(response) = response.pack() else {
                return;
            };
            if socket.send_to(&response, peer).await.is_err() {
                return;
            }
        }
    });
    let go = Oracle::start();
    let stamp = Stamp {
        protocol: StampProtocol::DnsCrypt,
        address: address.to_string().into_bytes(),
        public_key: vec![0; 32],
        provider: PROVIDER.as_bytes().to_vec(),
        properties: 0,
        path: vec![],
        hashes: vec![],
    };
    let query = question("one.example.test.", None);
    let ours = match Client::connect(&stamp, Transport::Udp, 0, TIMEOUT).await {
        Ok(client) => match client.exchange(&query).await {
            Ok(reply) => json!({"ok": hex(&reply.pack().unwrap())}),
            Err(error) => json!({"err": error.to_string()}),
        },
        Err(error) => json!({"err": error.to_string()}),
    };
    let request = json!({"op": "query", "stamp": stamp.encode(),
        "transport": "udp", "dns": hex(&query.pack().unwrap()), "udp_size": 0});
    let theirs = tokio::task::spawn_blocking(move || {
        let mut go = go;
        go.request(request)
    })
    .await
    .unwrap();
    server.abort();

    assert_eq!(ours, theirs, "REFUSED certificate query response");
}

#[test]
fn parsers_same_as_go() {
    let mut go = Oracle::start();
    let mut stamps = Vec::new();
    for protocol in 0..=4 {
        for address in [ADDRESS, "127.0.0.1", "[2001:db8::1]:443", "2001:db8::1", ""] {
            let input = go.ok(
                json!({"op": "encode_stamp", "address": address, "provider": PROVIDER,
                "path": "/dns-query", "protocol": protocol, "properties": 0x8000_0000_0000_0007_u64,
                "key": "31".repeat(32), "hashes": ["2a".repeat(32), "31".repeat(32)]}),
            );
            let input = input.as_str().unwrap();
            check_stamp(&mut go, input);
            stamps.push(
                URL_SAFE_NO_PAD
                    .decode(input.strip_prefix("sdns://").unwrap())
                    .unwrap(),
            );
        }
    }
    for input in [
        "",
        "1234",
        "sdns://",
        "sdns://A",
        "sdns://AA=",
        "sdns://AA\r\nA@",
        "sdns://////",
        "sdns://ABAé",
    ] {
        check_stamp(&mut go, input);
    }
    let fixture = go.ok(json!({"op": "serve", "transport": "udp", "construction": 1}));
    let certificate = unhex(fixture["certificate"].as_str().unwrap());
    check_cert(&mut go, &certificate);
    for n in [0, 4, 72, 123, 124] {
        check_cert(&mut go, &certificate[..n]);
    }
    let seconds = std::env::var("AGH_FUZZ_SECS").map_or(2, |s| s.parse().unwrap());
    let mut rng: u64 = std::env::var("AGH_FUZZ_SEED").map_or(1_879_181_995, |s| s.parse().unwrap());
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let t = Instant::now();
    let mut cases = 0;
    while t.elapsed() < Duration::from_secs(seconds) {
        let mut stamp = stamps[(next() as usize) % stamps.len()].clone();
        let mut cert = certificate.clone();
        for bytes in [&mut stamp, &mut cert] {
            let i = (next() as usize) % bytes.len();
            match next() % 4 {
                0 => bytes.truncate(i),
                1 => bytes[i] ^= next() as u8,
                2 => bytes.extend_from_slice(&next().to_be_bytes()),
                _ => {
                    bytes.remove(i);
                }
            }
        }
        check_stamp(
            &mut go,
            &format!("sdns://{}", URL_SAFE_NO_PAD.encode(stamp)),
        );
        check_cert(&mut go, &cert);
        cases += 2;
    }
    println!("DNSCrypt parser differential: {cases} generated cases, zero differences");
}

#[path = "oracle/hostile.rs"]
mod hostile;

fn question(name: &str, udp_size: Option<u16>) -> Msg {
    let mut query = Msg::default();
    query.set_question(name.as_bytes().to_vec(), TYPE_A);
    query.id = 0xfad1;
    if let Some(size) = udp_size {
        query.set_edns0(size, false);
    }
    query
}

fn local_handler(query: Msg, _: SocketAddr) -> Result<Option<Msg>, agh_dnscrypt::Error> {
    let mut response = Msg::default();
    response.set_reply(&query);
    response.recursion_available = true;
    let name = &query.question[0].name;
    if name == b"fail.example.test." {
        return Err(agh_dnscrypt::Error::msg("fixture handler failed"));
    }
    if name == b"drop.example.test." {
        return Ok(None);
    }
    let count = if name == b"many.example.test." { 48 } else { 1 };
    for i in 1..=count {
        response.answer.push(Record::new(
            name.clone(),
            TYPE_A,
            60,
            RData::A(Some(Ipv4Addr::new(192, 0, 2, i))),
        ));
    }
    Ok(Some(response))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_and_server_interoperate() {
    let mut go = Oracle::start();
    for (mode, transport) in [("udp", Transport::Udp), ("tcp", Transport::Tcp)] {
        for construction in [
            Construction::XSalsa20Poly1305,
            Construction::XChaCha20Poly1305,
        ] {
            let fixture = go
                .ok(json!({"op": "serve", "transport": mode, "construction": construction as u16}));
            let go_stamp = fixture["stamp"].as_str().unwrap();
            let go_certificate =
                Certificate::decode(&unhex(fixture["certificate"].as_str().unwrap())).unwrap();
            let go_provider_key: [u8; 32] =
                unhex(fixture["key"].as_str().unwrap()).try_into().unwrap();
            go_certificate.validate(&go_provider_key).unwrap();
            let client =
                Client::connect(&Stamp::decode(go_stamp).unwrap(), transport, 1536, TIMEOUT)
                    .await
                    .unwrap();
            assert_eq!(client.certificate().construction, construction);
            let server_secret = [0x31; 32];
            let pubkey = PublicKey::from(&StaticSecret::from(server_secret)).to_bytes();
            let mut certificate = Certificate {
                construction,
                signature: [0; 64],
                resolver_public: pubkey,
                client_magic: *b"test-onl",
                serial: 11,
                not_before: 1_700_000_000,
                not_after: 4_000_000_000,
            };
            let public_key = certificate.sign(&[0x23; 32]);
            let server = Resolver::new(PROVIDER, certificate, server_secret).unwrap();
            let server = server
                .start(
                    "127.0.0.1:0".parse().unwrap(),
                    transport,
                    |q, peer| async move { local_handler(q, peer) },
                )
                .await
                .unwrap();
            let rust_stamp = Stamp {
                protocol: StampProtocol::DnsCrypt,
                address: server.local_addr().to_string().into_bytes(),
                public_key: public_key.to_vec(),
                provider: PROVIDER.as_bytes().to_vec(),
                properties: 0,
                path: vec![],
                hashes: vec![],
            }
            .encode();
            let choices = [
                ("one.example.test.", None),
                ("many.example.test.", None),
                ("many.example.test.", Some(1472)),
                ("fail.example.test.", None),
            ];
            for (name, udp_size) in choices {
                let q = question(name, udp_size);
                let go_rx = go.ok(json!({"op": "query", "stamp": go_stamp, "transport": mode, "dns": hex(&q.pack().unwrap()), "udp_size": 1536}));
                let rust_rx = go.ok(json!({"op": "query", "stamp": rust_stamp, "transport": mode, "dns": hex(&q.pack().unwrap()), "udp_size": 1536}));
                let ours = client.exchange(&q).await.unwrap();
                assert_eq!(
                    json!(hex(&ours.pack().unwrap())),
                    go_rx,
                    "Rust client, {mode}, {construction:?}, {name}"
                );
                assert_eq!(
                    rust_rx, go_rx,
                    "Rust server, {mode}, {construction:?}, {name}"
                );
                let should_truncate =
                    mode == "udp" && name == "many.example.test." && udp_size.is_none();
                assert_eq!(ours.truncated, should_truncate);
                if should_truncate {
                    assert!(ours.answer.is_empty());
                }
            }
            server.shutdown().await.unwrap();
        }
    }
}
