//! Hostile packets: the same bytes go to the Go and the Rust server, and the
//! same hostile resolver answers the Go and the Rust client.

use std::sync::{Arc, Mutex};

use chacha20::{
    cipher::{
        consts::{U10, U16, U32},
        generic_array::GenericArray,
    },
    hchacha,
};
use crypto_secretbox::{
    Key, Nonce, XChaCha20Poly1305, XSalsa20Poly1305,
    aead::{Aead, KeyInit},
};
use salsa20::hsalsa;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};

use super::*;

const MAGIC: &[u8; 8] = b"test-onl";
const RESOLVER_MAGIC: &[u8; 8] = b"r6fnvWj8";
const RESOLVER_SECRET: [u8; 32] = [0x31; 32];
const CLIENT_SECRET: [u8; 32] = [0x44; 32];
const SIGNING_SEED: [u8; 32] = [0x23; 32];

#[derive(Clone, Copy)]
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    /// Damages `bytes` in one of a few ways.
    fn mutate(&mut self, bytes: &mut Vec<u8>) {
        for _ in 0..=self.below(3) {
            let i = self.below(bytes.len());
            match self.below(6) {
                0 => bytes.truncate(i),
                1 if !bytes.is_empty() => bytes[i] ^= 1 << self.below(8),
                // An XOR always changes the byte. Ciphertext differs between
                // the two clients, so setting a value could leave one intact.
                2 if !bytes.is_empty() => bytes[i] ^= self.next() as u8 | 1,
                3 => bytes.extend_from_slice(&self.next().to_be_bytes()),
                4 if !bytes.is_empty() => {
                    bytes.remove(i);
                }
                _ => bytes.insert(i.min(bytes.len()), [0, 0xc0, 1, 0xff][self.below(4)]),
            }
        }
    }
}

fn certificate(construction: Construction) -> (Certificate, [u8; 32]) {
    let mut certificate = Certificate {
        construction,
        signature: [0; 64],
        resolver_public: PublicKey::from(&StaticSecret::from(RESOLVER_SECRET)).to_bytes(),
        client_magic: *MAGIC,
        serial: 3,
        not_before: 1_700_000_000,
        not_after: 4_000_000_000,
    };
    let key = certificate.sign(&SIGNING_SEED);
    (certificate, key)
}

fn shared_key(construction: Construction, secret: [u8; 32], public: [u8; 32]) -> [u8; 32] {
    let raw = StaticSecret::from(secret)
        .diffie_hellman(&PublicKey::from(public))
        .to_bytes();
    let key = GenericArray::<u8, U32>::clone_from_slice(&raw);
    let zero = GenericArray::<u8, U16>::default();
    match construction {
        Construction::XSalsa20Poly1305 => hsalsa::<U10>(&key, &zero).into(),
        Construction::XChaCha20Poly1305 => hchacha::<U10>(&key, &zero).into(),
    }
}

fn seal(construction: Construction, key: &[u8; 32], nonce: &[u8; 24], plain: &[u8]) -> Vec<u8> {
    let (key, nonce) = (Key::from_slice(key), Nonce::from_slice(nonce));
    match construction {
        Construction::XSalsa20Poly1305 => XSalsa20Poly1305::new(key).encrypt(nonce, plain),
        Construction::XChaCha20Poly1305 => XChaCha20Poly1305::new(key).encrypt(nonce, plain),
    }
    .unwrap()
}

fn open(construction: Construction, key: &[u8; 32], nonce: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let (key, nonce) = (Key::from_slice(key), Nonce::from_slice(nonce));
    match construction {
        Construction::XSalsa20Poly1305 => XSalsa20Poly1305::new(key).decrypt(nonce, data),
        Construction::XChaCha20Poly1305 => XChaCha20Poly1305::new(key).decrypt(nonce, data),
    }
    .ok()
}

/// Pads `packet`, damaging the padding now and then.
fn pad(rng: &mut Rng, packet: &[u8]) -> Vec<u8> {
    let mut padded = packet.to_vec();
    padded.push(0x80);
    padded.resize((padded.len().max(256)).div_ceil(64) * 64, 0);
    if rng.below(8) == 0 {
        let tail = packet.len().saturating_sub(2);
        let mut end = padded.split_off(tail);
        rng.mutate(&mut end);
        padded.extend_from_slice(&end);
    }
    padded
}

fn queries() -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for name in ["one", "many", "fail", "drop", "a\\.b"] {
        let name = format!("{name}.example.test.");
        all.push(question(&name, None));
        all.push(question(&name, Some(1232)));
    }
    all.push(question("one.example.test.", Some(0)));
    let mut two = question("one.example.test.", None);
    two.question.push(two.question[0].clone());
    all.push(two);
    let mut reply = question("one.example.test.", None);
    reply.response = true;
    all.push(reply);
    let mut none = question("one.example.test.", None);
    none.question.clear();
    all.push(none);
    all.iter().map(|q| q.pack().unwrap()).collect()
}

fn handshakes() -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for name in [
        "2.dnscrypt-cert.example.test.",
        "2.DNSCRYPT-CERT.Example.Test.",
        "other.example.test.",
        "2\\.dnscrypt-cert.example.test.",
    ] {
        for qtype in [agh_dnsmsg::TYPE_TXT, TYPE_A] {
            let mut query = Msg::default();
            query.set_question(name.as_bytes().to_vec(), qtype);
            query.id = 0x1234;
            all.push(query.pack().unwrap());
            query.set_edns0(4096, true);
            all.push(query.pack().unwrap());
            query.response = true;
            all.push(query.pack().unwrap());
        }
    }
    all
}

/// One hostile client packet.
fn client_packet(
    rng: &mut Rng,
    construction: Construction,
    handshakes: &[Vec<u8>],
    queries: &[Vec<u8>],
) -> Vec<u8> {
    match rng.below(8) {
        0 => (0..rng.below(600)).map(|_| rng.next() as u8).collect(),
        1 | 2 => {
            let mut packet = handshakes[rng.below(handshakes.len())].clone();
            if rng.below(4) != 0 {
                rng.mutate(&mut packet);
            }
            packet
        }
        kind => {
            let mut dns = queries[rng.below(queries.len())].clone();
            if kind >= 5 {
                rng.mutate(&mut dns);
            }
            let public = PublicKey::from(&StaticSecret::from(CLIENT_SECRET)).to_bytes();
            let server = PublicKey::from(&StaticSecret::from(RESOLVER_SECRET)).to_bytes();
            let key = shared_key(construction, CLIENT_SECRET, server);
            let mut nonce = [0; 24];
            nonce[..8].copy_from_slice(&rng.next().to_be_bytes());
            let mut packet = MAGIC.to_vec();
            packet.extend_from_slice(&public);
            packet.extend_from_slice(&nonce[..12]);
            packet.extend(seal(construction, &key, &nonce, &pad(rng, &dns)));
            if kind == 7 {
                rng.mutate(&mut packet);
            }
            packet
        }
    }
}

/// What a reply says, without the parts that differ between runs.
fn describe(construction: Construction, request: &[u8], reply: &[u8]) -> String {
    if !reply.starts_with(RESOLVER_MAGIC) {
        return format!("plain {}", hex(reply));
    }
    let server = PublicKey::from(&StaticSecret::from(RESOLVER_SECRET)).to_bytes();
    let key = shared_key(construction, CLIENT_SECRET, server);
    assert_eq!(&reply[8..20], &request[40..52], "client nonce");
    let plain = open(construction, &key, &reply[8..32], &reply[32..]).expect("reply decrypts");
    let end = plain.iter().rposition(|&b| b != 0).unwrap();
    assert_eq!(plain[end], 0x80);
    format!("sealed {} {}", plain.len(), hex(&plain[..end]))
}

fn frame(packet: &[u8]) -> Vec<u8> {
    let mut frame = (packet.len() as u16).to_be_bytes().to_vec();
    frame.extend_from_slice(packet);
    frame
}

/// Sends the packet and then a certificate query, and returns every reply.
async fn probe_tcp(address: &str, construction: Construction, packet: &[u8]) -> Vec<String> {
    let mut sentinel = Msg::default();
    sentinel.set_question(PROVIDER_FQDN.to_vec(), agh_dnsmsg::TYPE_TXT);
    sentinel.id = 0xbeef;
    let mut request = frame(packet);
    request.extend(frame(&sentinel.pack().unwrap()));
    let mut stream = TcpStream::connect(address).await.unwrap();
    // The server may close before it has taken everything.
    let _ = stream.write_all(&request).await;
    let _ = stream.shutdown().await;
    let mut replies = Vec::new();
    let read = async {
        while let Ok(size) = stream.read_u16().await {
            let mut reply = vec![0; usize::from(size)];
            if stream.read_exact(&mut reply).await.is_err() {
                break;
            }
            replies.push(describe(construction, packet, &reply));
        }
    };
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("connection stays open");
    replies
}

const PROVIDER_FQDN: &[u8] = b"2.dnscrypt-cert.example.test.";

async fn probe_udp(
    address: &str,
    construction: Construction,
    packet: &[u8],
    wait: Duration,
) -> Option<String> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(packet, address).await.unwrap();
    let mut reply = vec![0; 4096];
    let (size, _) = tokio::time::timeout(wait, socket.recv_from(&mut reply))
        .await
        .ok()?
        .unwrap();
    Some(describe(construction, packet, &reply[..size]))
}

async fn probe_udp_pair(
    go_address: &str,
    rust_address: &str,
    construction: Construction,
    packet: &[u8],
    wait: Duration,
) -> (Option<String>, Option<String>) {
    tokio::join!(
        probe_udp(go_address, construction, packet, wait),
        probe_udp(rust_address, construction, packet, wait),
    )
}

/// The hostile resolver's answer to the current case.
#[derive(Clone, Copy)]
struct Case {
    /// Damage the certificate reply, or else the encrypted one.
    certificate: bool,
    seed: u64,
}

fn hostile_reply(construction: Construction, case: Case, request: &[u8]) -> Vec<u8> {
    let mut rng = Rng(case.seed);
    if !request.starts_with(MAGIC) {
        let query = Msg::unpack(request).unwrap();
        let (certificate, _) = certificate(construction);
        let mut response = Msg::default();
        response.set_reply(&query);
        let mut text = certificate.encode();
        if case.certificate && rng.below(3) == 0 {
            rng.mutate(&mut text);
        }
        let escaped = text.iter().flat_map(|b| format!("\\{b:03}").into_bytes());
        response.answer.push(Record::new(
            query.question[0].name.clone(),
            agh_dnsmsg::TYPE_TXT,
            60,
            RData::Txt(vec![escaped.collect()]),
        ));
        let mut response = response.pack().unwrap();
        if case.certificate {
            let mut damaged = response.clone();
            match rng.below(4) {
                0 => {}
                1 => damaged[rng.below(2)] ^= 1,
                _ => rng.mutate(&mut damaged),
            }
            // A pointer into the ID makes the outcome depend on the random ID
            // each client picks, so there is nothing to compare.
            if !damaged.windows(2).any(|w| w[0] == 0xc0 && w[1] < 2) {
                response = damaged;
            }
        }
        return frame(&response);
    }
    let public: [u8; 32] = request[8..40].try_into().unwrap();
    let key = shared_key(construction, RESOLVER_SECRET, public);
    let mut nonce = [0; 24];
    nonce[..12].copy_from_slice(&request[40..52]);
    let query = open(construction, &key, &nonce, &request[52..]).unwrap();
    let end = query.iter().rposition(|&b| b != 0).unwrap();
    let query = Msg::unpack(&query[..end]).unwrap();
    let mut response = local_handler(query, ([127, 0, 0, 1], 1).into())
        .unwrap()
        .unwrap()
        .pack()
        .unwrap();
    let damage = if case.certificate { 0 } else { rng.below(6) };
    if damage == 1 || damage == 2 {
        rng.mutate(&mut response);
    }
    if damage == 3 {
        nonce[rng.below(12)] ^= 1;
    }
    nonce[12..].copy_from_slice(&[7; 12]);
    let padded = if damage == 0 {
        pad(&mut Rng(1), &response)
    } else {
        pad(&mut rng, &response)
    };
    let mut reply = RESOLVER_MAGIC.to_vec();
    reply.extend_from_slice(&nonce);
    reply.extend(seal(construction, &key, &nonce, &padded));
    if damage == 4 {
        rng.mutate(&mut reply);
    }
    let mut reply = frame(&reply);
    if damage == 5 {
        rng.mutate(&mut reply);
    }
    reply
}

async fn hostile_resolver(construction: Construction, case: Arc<Mutex<Case>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let case = *case.lock().unwrap();
            tokio::spawn(async move {
                let Ok(size) = stream.read_u16().await else {
                    return;
                };
                let mut request = vec![0; usize::from(size)];
                if stream.read_exact(&mut request).await.is_ok() {
                    let reply = hostile_reply(construction, case, &request);
                    let _ = stream.write_all(&reply).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    address
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostile_packets_same_as_go() {
    let go = Arc::new(Mutex::new(Oracle::start()));
    let handshakes = handshakes();
    let queries = queries();
    let constructions = [
        Construction::XSalsa20Poly1305,
        Construction::XChaCha20Poly1305,
    ];
    let case = [(); 2].map(|()| {
        Arc::new(Mutex::new(Case {
            certificate: false,
            seed: 1,
        }))
    });
    let mut targets = Vec::new();
    for (i, construction) in constructions.into_iter().enumerate() {
        let (certificate, key) = certificate(construction);
        let mut servers = Vec::new();
        let mut addresses = Vec::new();
        for (mode, transport) in [("tcp", Transport::Tcp), ("udp", Transport::Udp)] {
            let go_address = go.lock().unwrap().ok(json!({"op": "serve_shared",
                "transport": mode, "certificate": hex(&certificate.encode()),
                "secret": hex(&RESOLVER_SECRET)}));
            let server = Resolver::new(PROVIDER, certificate.clone(), RESOLVER_SECRET)
                .unwrap()
                .start(
                    "127.0.0.1:0".parse().unwrap(),
                    transport,
                    |q, peer| async move { local_handler(q, peer) },
                )
                .await
                .unwrap();
            addresses.push([
                go_address.as_str().unwrap().to_owned(),
                server.local_addr().to_string(),
            ]);
            servers.push(server);
        }
        let resolver = hostile_resolver(construction, case[i].clone()).await;
        let stamp = Stamp {
            protocol: StampProtocol::DnsCrypt,
            address: resolver.into_bytes(),
            public_key: key.to_vec(),
            provider: PROVIDER.as_bytes().to_vec(),
            properties: 0,
            path: vec![],
            hashes: vec![],
        };
        targets.push((construction, addresses, stamp, servers));
    }

    let seed: u64 = std::env::var("AGH_FUZZ_SEED").map_or(1_879_181_995, |s| s.parse().unwrap());
    let seconds = std::env::var("AGH_FUZZ_SECS").map_or(2, |s| s.parse().unwrap());
    let mut rng = Rng(seed);

    for (construction, addresses, _, _) in &targets {
        let [go_udp, rust_udp] = &addresses[1];
        for _ in 0..40 {
            let packet = client_packet(&mut rng, *construction, &handshakes, &queries);
            // Linux cuts longer datagrams at the 1252 byte read buffer.
            // A short wait keeps the no-reply cases quick; on a loaded machine
            // a difference gets a second, longer look.
            let (mut theirs, mut ours) = (None, None);
            for wait in [200, 2000].map(Duration::from_millis) {
                (theirs, ours) =
                    probe_udp_pair(go_udp, rust_udp, *construction, &packet, wait).await;
                if ours == theirs {
                    break;
                }
            }
            assert_eq!(ours, theirs, "udp {construction:?} {}", hex(&packet));
        }
    }

    let started = Instant::now();
    let (mut tcp_server_packets, mut udp_server_probes, mut udp_server_replies) = (0, 0, 0);
    let mut udp_probes_by_construction = [0; 2];
    let (mut to_client, mut accepted) = (0, 0);
    while started.elapsed() < Duration::from_secs(seconds) {
        for (i, (construction, addresses, stamp, _)) in targets.iter().enumerate() {
            let [go_tcp, rust_tcp] = &addresses[0];
            for _ in 0..8 {
                let packet = client_packet(&mut rng, *construction, &handshakes, &queries);
                let ours = probe_tcp(rust_tcp, *construction, &packet).await;
                let theirs = probe_tcp(go_tcp, *construction, &packet).await;
                assert_eq!(
                    ours,
                    theirs,
                    "server, {construction:?}, packet {}",
                    hex(&packet)
                );
                tcp_server_packets += 1;
            }

            let [go_udp, rust_udp] = &addresses[1];
            let packet = client_packet(&mut rng, *construction, &handshakes, &queries);
            let (mut theirs, mut ours) = probe_udp_pair(
                go_udp,
                rust_udp,
                *construction,
                &packet,
                Duration::from_millis(200),
            )
            .await;
            if ours != theirs {
                (theirs, ours) = probe_udp_pair(
                    go_udp,
                    rust_udp,
                    *construction,
                    &packet,
                    Duration::from_secs(2),
                )
                .await;
            }
            assert_eq!(
                ours,
                theirs,
                "UDP server, {construction:?}, packet {}",
                hex(&packet)
            );
            udp_server_probes += 1;
            udp_server_replies += usize::from(ours.is_some());
            udp_probes_by_construction[i] += 1;

            let current = Case {
                certificate: rng.below(2) == 0,
                seed: rng.next() | 1,
            };
            *case[i].lock().unwrap() = current;
            let query = question("one.example.test.", None);
            let ours = match Client::connect(stamp, Transport::Tcp, 0, TIMEOUT).await {
                Ok(client) => client.exchange(&query).await,
                Err(error) => Err(error),
            };
            let ours = ours.map(|reply| hex(&reply.pack().unwrap()));
            let request = json!({"op": "query", "stamp": stamp.encode(), "transport": "tcp",
                "dns": hex(&query.pack().unwrap()), "udp_size": 0});
            let oracle = go.clone();
            let theirs =
                tokio::task::spawn_blocking(move || oracle.lock().unwrap().request(request))
                    .await
                    .unwrap();
            let theirs = theirs.get("ok").and_then(Value::as_str);
            assert_eq!(
                ours.as_ref().ok().map(String::as_str),
                theirs,
                "client, {construction:?}, certificate {}, seed {}, Rust error {:?}",
                current.certificate,
                current.seed,
                ours.as_ref().err()
            );
            accepted += usize::from(theirs.is_some());
            to_client += 1;
        }
    }
    println!(
        "DNSCrypt hostile differential: {tcp_server_packets} TCP server packets, \
         {udp_server_probes} UDP probes ({udp_server_replies} replies; XSalsa {}, XChaCha {}), \
         {to_client} client cases ({accepted} accepted), zero differences",
        udp_probes_by_construction[0], udp_probes_by_construction[1],
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_client_exchange_matches_go_on_bad_server_nonce() {
    let mut go = Oracle::start();
    let construction = Construction::XSalsa20Poly1305;
    let (_, key) = certificate(construction);
    let case = Arc::new(Mutex::new(Case {
        certificate: false,
        seed: 3,
    }));
    let resolver = hostile_resolver(construction, case).await;
    let stamp = Stamp {
        protocol: StampProtocol::DnsCrypt,
        address: resolver.into_bytes(),
        public_key: key.to_vec(),
        provider: PROVIDER.as_bytes().to_vec(),
        properties: 0,
        path: vec![],
        hashes: vec![],
    };
    let query = question("one.example.test.", None);

    let ours = match Client::connect(&stamp, Transport::Tcp, 0, TIMEOUT).await {
        Ok(client) => client
            .exchange(&query)
            .await
            .map(|reply| hex(&reply.pack().unwrap())),
        Err(error) => Err(error),
    };
    let ours = match ours {
        Ok(reply) => json!({"ok": reply}),
        Err(error) => json!({"err": error.to_string()}),
    };
    let theirs = go.request(json!({"op": "query", "stamp": stamp.encode(),
        "transport": "tcp", "dns": hex(&query.pack().unwrap()), "udp_size": 0}));

    assert_eq!(ours, theirs, "full client exchange with an invalid nonce");
}
