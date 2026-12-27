use std::{
    error::Error,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use agh_dnscrypt::{
    Construction, Resolver, ResolverConfig, Stamp, StampProtocol, Transport as DnsCryptTransport,
};
use agh_dnsmsg::{Msg, RData, Record, TYPE_A, TYPE_TXT};
use agh_dnsproxy::{
    Config, DnsCryptUpstream, Doh3Upstream, DohRaceUpstream, DohUpstream, DohVersion, DoqUpstream,
    DotUpstream, Exchange, ListenerConfig, Proxy, Upstream, upstream_from_address,
    upstream_from_stamp,
};
use bytes::{Buf, Bytes};
use quinn::{Endpoint, crypto::rustls::QuicClientConfig};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Echo;

impl Upstream for Echo {
    fn address(&self) -> &str {
        "echo"
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(async move {
            let mut response = Msg::default();
            response.set_reply(request);
            Ok(response)
        })
    }
}

struct LargeEcho;

impl Upstream for LargeEcho {
    fn address(&self) -> &str {
        "large-echo"
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(async move {
            let mut response = Msg::default();
            response.set_reply(request);
            response.answer.push(Record::new(
                request.question[0].name.clone(),
                TYPE_TXT,
                60,
                RData::Txt(vec![vec![b'x'; 250]; 180]),
            ));
            Ok(response)
        })
    }
}

struct RecordedEcho(Arc<AtomicUsize>);

impl Upstream for RecordedEcho {
    fn address(&self) -> &str {
        "recorded-echo"
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(async move {
            self.0.store(usize::from(request.id), Ordering::Relaxed);
            let mut response = Msg::default();
            response.set_reply(request);
            Ok(response)
        })
    }
}

fn ca_certificate_path() -> std::path::PathBuf {
    let inputs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../app-inputs");
    inputs.join("cert.pem")
}

fn server_tls() -> Result<rustls::ServerConfig, Box<dyn Error>> {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata");
    let cert_path = testdata.join("transport-leaf-cert.pem");
    let key_path = testdata.join("transport-leaf-key.pem");
    let certificates = CertificateDer::pem_file_iter(cert_path)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_path)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certificates, key)?)
}

fn client_tls(alpn: &[u8]) -> Result<rustls::ClientConfig, Box<dyn Error>> {
    let certificate = CertificateDer::pem_file_iter(ca_certificate_path())?
        .next()
        .ok_or("test certificate is missing")??;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = if alpn.is_empty() {
        Vec::new()
    } else {
        vec![alpn.to_vec()]
    };
    Ok(config)
}

fn reserve_tcp_udp_address() -> Result<SocketAddr, Box<dyn Error>> {
    for _ in 0..16 {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0")?;
        let address = tcp.local_addr()?;
        if let Ok(udp) = std::net::UdpSocket::bind(address) {
            drop(udp);
            drop(tcp);
            return Ok(address);
        }
    }
    Err("could not reserve a local TCP/UDP port pair".into())
}

#[tokio::test]
async fn doq_listener_answers_one_length_prefixed_query() -> Result<(), Box<dyn Error>> {
    let proxy = Arc::new(Proxy::new(Config {
        upstreams: vec![Arc::new(Echo)],
        ..Config::default()
    })?);
    let listeners = proxy
        .listen(ListenerConfig {
            doq: vec!["127.0.0.1:0".parse()?],
            tls_config: Some(Arc::new(server_tls()?)),
            ..ListenerConfig::default()
        })
        .await?;
    let address = listeners.doq[0];

    let client_tls = QuicClientConfig::try_from(client_tls(b"doq")?)?;
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(client_tls)));
    let connection = endpoint.connect(address, "dns.example.com")?.await?;
    let (mut send, mut recv) = connection.open_bi().await?;
    let mut request = Msg::default();
    request.set_question(b"example.test.".to_vec(), TYPE_A);
    request.id = 0x1234;
    let wire = request.pack()?;
    send.write_u16(wire.len() as u16).await?;
    send.write_all(&wire).await?;
    send.finish()?;

    let size = usize::from(recv.read_u16().await?);
    let mut response = vec![0; size];
    recv.read_exact(&mut response).await?;
    let response = Msg::unpack(&response)?;
    assert!(response.response);
    assert_eq!(response.id, request.id);
    assert_eq!(response.question, request.question);

    connection.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    listeners.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn doq_listener_returns_large_response() -> Result<(), Box<dyn Error>> {
    let proxy = Arc::new(Proxy::new(Config {
        upstreams: vec![Arc::new(LargeEcho)],
        ..Config::default()
    })?);
    let listeners = proxy
        .listen(ListenerConfig {
            doq: vec!["127.0.0.1:0".parse()?],
            tls_config: Some(Arc::new(server_tls()?)),
            ..ListenerConfig::default()
        })
        .await?;
    let upstream = DoqUpstream::new(
        listeners.doq[0],
        "dns.example.com",
        client_tls(b"doq")?,
        std::time::Duration::from_secs(2),
    )?;
    let mut request = Msg::default();
    request.set_question(b"large.example.test.".to_vec(), TYPE_TXT);
    request.id = 0x2456;
    let response = upstream.exchange(&request).await?;
    assert!(!response.truncated);
    assert_eq!(response.id, request.id);
    assert_eq!(response.answer.len(), 1);
    assert!(response.pack()?.len() > 32_000);
    listeners.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn doh3_listener_answers_post_request() -> Result<(), Box<dyn Error>> {
    let proxy = Arc::new(Proxy::new(Config {
        upstreams: vec![Arc::new(Echo)],
        ..Config::default()
    })?);
    let listeners = proxy
        .listen(ListenerConfig {
            https3: vec!["127.0.0.1:0".parse()?],
            tls_config: Some(Arc::new(server_tls()?)),
            ..ListenerConfig::default()
        })
        .await?;
    let address = listeners.https3[0];

    let client_tls = QuicClientConfig::try_from(client_tls(b"h3")?)?;
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(client_tls)));
    let connection = endpoint.connect(address, "dns.example.com")?.await?;
    let (mut driver, mut sender) = h3::client::builder()
        .build(h3_quinn::Connection::new(connection.clone()))
        .await?;
    let driver_task = tokio::spawn(async move { driver.wait_idle().await });

    let mut request = Msg::default();
    request.set_question(b"example.test.".to_vec(), TYPE_A);
    request.id = 0x2345;
    let wire = request.pack()?;
    let http_request = http::Request::post("https://dns.example.com/dns-query")
        .header("content-type", "application/dns-message")
        .body(())?;
    let mut stream = sender.send_request(http_request).await?;
    stream.send_data(Bytes::from(wire)).await?;
    stream.finish().await?;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        let size = chunk.remaining();
        body.extend_from_slice(&chunk.copy_to_bytes(size));
    }
    let response = Msg::unpack(&body)?;
    assert!(response.response);
    assert_eq!(response.id, request.id);
    assert_eq!(response.question, request.question);

    connection.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    driver_task.abort();
    listeners.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn dnscrypt_upstream_uses_sdns_stamp_and_restores_query_id() -> Result<(), Box<dyn Error>> {
    let resolver_config = ResolverConfig::from_signing_seed(
        "example.test",
        [0x23; 32],
        Construction::XSalsa20Poly1305,
        std::time::Duration::from_secs(3600),
    )?;
    let resolver = Resolver::new(
        resolver_config.provider.clone(),
        resolver_config.new_certificate()?,
        resolver_config.resolver_secret,
    )?;
    let server = resolver
        .start(
            "127.0.0.1:0".parse()?,
            DnsCryptTransport::Udp,
            |query, _| async move {
                let mut response = Msg::default();
                response.set_reply(&query);
                Ok(response)
            },
        )
        .await?;
    let stamp = resolver_config
        .create_stamp(&server.local_addr().to_string())
        .encode();
    let upstream = DnsCryptUpstream::from_stamp(
        &stamp,
        DnsCryptTransport::Udp,
        512,
        std::time::Duration::from_secs(1),
    )
    .await?;
    let mut request = Msg::default();
    request.set_question(b"example.test.".to_vec(), TYPE_A);
    request.id = 0x3456;
    let response = upstream.exchange(&request).await?;
    assert!(response.response);
    assert_eq!(response.id, request.id);
    assert_eq!(response.question, request.question);
    server.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn dnscrypt_upstream_retries_truncated_udp_over_tcp() -> Result<(), Box<dyn Error>> {
    let resolver_config = ResolverConfig::from_signing_seed(
        "example.test",
        [0x24; 32],
        Construction::XSalsa20Poly1305,
        std::time::Duration::from_secs(3600),
    )?;
    let resolver = Resolver::new(
        resolver_config.provider.clone(),
        resolver_config.new_certificate()?,
        resolver_config.resolver_secret,
    )?;
    let udp_count = Arc::new(AtomicUsize::new(0));
    let tcp_count = Arc::new(AtomicUsize::new(0));
    let tcp_seen = tcp_count.clone();
    let tcp = resolver
        .clone()
        .start(
            "127.0.0.1:0".parse()?,
            DnsCryptTransport::Tcp,
            move |query, _| {
                tcp_seen.fetch_add(1, Ordering::Relaxed);
                async move {
                    let mut response = Msg::default();
                    response.set_reply(&query);
                    response.answer.push(Record::new(
                        query.question[0].name.clone(),
                        TYPE_TXT,
                        60,
                        RData::Txt(vec![vec![b'x'; 250]; 180]),
                    ));
                    Ok(response)
                }
            },
        )
        .await?;
    let udp_seen = udp_count.clone();
    let udp = resolver
        .start(tcp.local_addr(), DnsCryptTransport::Udp, move |query, _| {
            udp_seen.fetch_add(1, Ordering::Relaxed);
            async move {
                let mut response = Msg::default();
                response.set_reply(&query);
                response.truncated = true;
                Ok(response)
            }
        })
        .await?;
    let stamp = resolver_config
        .create_stamp(&tcp.local_addr().to_string())
        .encode();
    let upstream = DnsCryptUpstream::from_stamp(
        &stamp,
        DnsCryptTransport::Udp,
        512,
        std::time::Duration::from_secs(2),
    )
    .await?;
    let mut request = Msg::default();
    request.set_question(b"example.test.".to_vec(), TYPE_TXT);
    request.id = 0x3478;
    let response = upstream.exchange(&request).await?;
    assert!(!response.truncated);
    assert_eq!(response.id, request.id);
    assert_eq!(response.answer.len(), 1);
    assert_eq!(udp_count.load(Ordering::Relaxed), 1);
    assert_eq!(tcp_count.load(Ordering::Relaxed), 1);

    tcp.shutdown().await?;
    udp.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn dnscrypt_upstream_defers_dial_and_observes_deadline() -> Result<(), Box<dyn Error>> {
    let resolver_config = ResolverConfig::from_signing_seed(
        "example.test",
        [0x25; 32],
        Construction::XSalsa20Poly1305,
        std::time::Duration::from_secs(3600),
    )?;
    let resolver = Resolver::new(
        resolver_config.provider.clone(),
        resolver_config.new_certificate()?,
        resolver_config.resolver_secret,
    )?;
    let server = resolver
        .start(
            "127.0.0.1:0".parse()?,
            DnsCryptTransport::Udp,
            |query, _| async move {
                let mut response = Msg::default();
                response.set_reply(&query);
                Ok(response)
            },
        )
        .await?;
    let stamp = resolver_config
        .create_stamp(&server.local_addr().to_string())
        .encode();
    server.shutdown().await?;
    let upstream = DnsCryptUpstream::from_stamp(
        &stamp,
        DnsCryptTransport::Udp,
        512,
        std::time::Duration::from_nanos(1),
    )
    .await?;
    let mut request = Msg::default();
    request.set_question(b"example.test.".to_vec(), TYPE_A);
    assert!(upstream.exchange(&request).await.is_err());
    Ok(())
}

#[tokio::test]
async fn dnscrypt_upstream_recovers_after_resolver_restart() -> Result<(), Box<dyn Error>> {
    let resolver_config = ResolverConfig::from_signing_seed(
        "example.test",
        [0x26; 32],
        Construction::XSalsa20Poly1305,
        std::time::Duration::from_secs(3600),
    )?;
    let resolver = Resolver::new(
        resolver_config.provider.clone(),
        resolver_config.new_certificate()?,
        resolver_config.resolver_secret,
    )?;
    let restarted_resolver = resolver.clone();
    let handler = |query: Msg, _| async move {
        let mut response = Msg::default();
        response.set_reply(&query);
        Ok(response)
    };
    let server = resolver
        .start("127.0.0.1:0".parse()?, DnsCryptTransport::Udp, handler)
        .await?;
    let address = server.local_addr();
    let stamp = resolver_config.create_stamp(&address.to_string()).encode();
    let upstream = DnsCryptUpstream::from_stamp(
        &stamp,
        DnsCryptTransport::Udp,
        512,
        std::time::Duration::from_millis(500),
    )
    .await?;
    server.shutdown().await?;

    let mut request = Msg::default();
    request.set_question(b"restart.example.test.".to_vec(), TYPE_A);
    assert!(upstream.exchange(&request).await.is_err());

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let restarted = restarted_resolver
        .start(address, DnsCryptTransport::Udp, handler)
        .await?;
    let response = upstream.exchange(&request).await?;
    assert!(response.response);
    assert_eq!(response.question, request.question);
    restarted.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn sdns_stamps_select_plain_dot_doh_doq_and_dnscrypt_upstreams() -> Result<(), Box<dyn Error>>
{
    let address = b"127.0.0.1:53053".to_vec();
    let provider = b"dns.example.com".to_vec();
    let make_stamp = |protocol, path: &[u8]| Stamp {
        protocol,
        properties: 0,
        address: address.clone(),
        provider: provider.clone(),
        public_key: vec![0x31; 32],
        hashes: Vec::new(),
        path: path.to_vec(),
    };
    let cases = [
        (make_stamp(StampProtocol::Plain, b""), "127.0.0.1:53053"),
        (
            make_stamp(StampProtocol::Dot, b""),
            "tls://dns.example.com:853",
        ),
        (
            make_stamp(StampProtocol::Doh, b"/dns-query"),
            "https://dns.example.com:443/dns-query",
        ),
        (
            make_stamp(StampProtocol::Doq, b""),
            "quic://dns.example.com:853",
        ),
        (make_stamp(StampProtocol::DnsCrypt, b""), "dnscrypt stamp"),
    ];
    for (stamp, expected_address) in cases {
        let encoded = stamp.encode();
        let upstream = upstream_from_stamp(
            &encoded,
            client_tls(b"")?,
            DnsCryptTransport::Udp,
            512,
            std::time::Duration::from_secs(1),
        )
        .await?;
        if expected_address == "dnscrypt stamp" {
            assert_eq!(upstream.address(), encoded);
        } else {
            assert_eq!(upstream.address(), expected_address);
        }
    }
    Ok(())
}

#[tokio::test]
async fn upstream_address_parser_selects_schemes_and_default_ports() -> Result<(), Box<dyn Error>> {
    let cases = [
        ("127.0.0.1", "127.0.0.1:53"),
        ("[::1]", "[::1]:53"),
        ("udp://127.0.0.1:53053", "127.0.0.1:53053"),
        ("tcp://127.0.0.1:53053", "tcp://127.0.0.1:53053"),
        ("tls://127.0.0.1:53053", "tls://127.0.0.1:53053"),
        (
            "https://127.0.0.1:53053/dns-query",
            "https://127.0.0.1:53053/dns-query",
        ),
        (
            "h3://127.0.0.1:53053/dns-query",
            "https://127.0.0.1:53053/dns-query",
        ),
        ("quic://127.0.0.1:53053", "quic://127.0.0.1:53053"),
    ];
    for (address, expected) in cases {
        let upstream = upstream_from_address(
            address,
            client_tls(b"")?,
            DohVersion::Auto,
            DnsCryptTransport::Udp,
            512,
            std::time::Duration::from_secs(1),
        )
        .await?;
        assert_eq!(upstream.address(), expected);
    }
    assert!(
        upstream_from_address(
            "other://127.0.0.1",
            client_tls(b"")?,
            DohVersion::Auto,
            DnsCryptTransport::Udp,
            512,
            std::time::Duration::from_secs(1),
        )
        .await
        .is_err()
    );
    assert!(
        upstream_from_address(
            "quic://127.0.0.1:70000",
            client_tls(b"")?,
            DohVersion::Auto,
            DnsCryptTransport::Udp,
            512,
            std::time::Duration::from_secs(1),
        )
        .await
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn doq_and_doh3_upstreams_share_listener_and_restore_ids() -> Result<(), Box<dyn Error>> {
    let observed_id = Arc::new(AtomicUsize::new(usize::MAX));
    let proxy = Arc::new(Proxy::new(Config {
        upstreams: vec![Arc::new(RecordedEcho(observed_id.clone()))],
        ..Config::default()
    })?);
    let listeners = proxy
        .listen(ListenerConfig {
            doq: vec!["127.0.0.1:0".parse()?],
            https3: vec!["127.0.0.1:0".parse()?],
            tls_config: Some(Arc::new(server_tls()?)),
            ..ListenerConfig::default()
        })
        .await?;
    let doq = DoqUpstream::new(
        listeners.doq[0],
        "dns.example.com",
        client_tls(b"doq")?,
        std::time::Duration::from_secs(2),
    )?;
    let doh3 = Doh3Upstream::new(
        listeners.https3[0],
        "dns.example.com",
        "/dns-query",
        client_tls(b"h3")?,
        std::time::Duration::from_secs(2),
    )?;
    for index in 0..10u16 {
        let mut request = Msg::default();
        request.set_question(b"example.test.".to_vec(), TYPE_A);
        request.id = 0x4567 + index;

        let response = doq.exchange(&request).await?;
        assert_eq!(response.id, request.id);
        assert_eq!(response.question, request.question);
        assert_eq!(observed_id.load(Ordering::Relaxed), 0);

        let response = doh3.exchange(&request).await?;
        assert_eq!(response.id, request.id);
        assert_eq!(response.question, request.question);
        assert_eq!(observed_id.load(Ordering::Relaxed), 0);
    }

    listeners.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn doq_and_doh3_upstreams_reconnect_after_server_restart() -> Result<(), Box<dyn Error>> {
    let proxy = Arc::new(Proxy::new(Config {
        upstreams: vec![Arc::new(Echo)],
        ..Config::default()
    })?);
    let tls = Arc::new(server_tls()?);
    let first = proxy
        .listen(ListenerConfig {
            doq: vec!["127.0.0.1:0".parse()?],
            https3: vec!["127.0.0.1:0".parse()?],
            tls_config: Some(tls.clone()),
            ..ListenerConfig::default()
        })
        .await?;
    let address = first.doq[0];
    let doq = DoqUpstream::new(
        address,
        "dns.example.com",
        client_tls(b"doq")?,
        std::time::Duration::from_secs(2),
    )?;
    let doh3 = Doh3Upstream::new(
        address,
        "dns.example.com",
        "/dns-query",
        client_tls(b"h3")?,
        std::time::Duration::from_secs(2),
    )?;
    let mut request = Msg::default();
    request.set_question(b"example.test.".to_vec(), TYPE_A);
    request.id = 0x6789;
    assert_eq!(doq.exchange(&request).await?.id, request.id);
    assert_eq!(doh3.exchange(&request).await?.id, request.id);

    first.shutdown().await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let second = proxy
        .listen(ListenerConfig {
            doq: vec![address],
            https3: vec![address],
            tls_config: Some(Arc::new(server_tls()?)),
            ..ListenerConfig::default()
        })
        .await
        .map_err(|error| std::io::Error::other(format!("restarting QUIC listener: {error}")))?;
    let doq = Arc::new(doq);
    let doh3 = Arc::new(doh3);
    let mut exchanges = Vec::new();
    for index in 0..8_u16 {
        let doq = Arc::clone(&doq);
        let doh3 = Arc::clone(&doh3);
        let mut concurrent_request = request.clone();
        concurrent_request.id += index + 1;
        exchanges.push(tokio::spawn(async move {
            let doq_response = doq.exchange(&concurrent_request).await?;
            if doq_response.id != concurrent_request.id {
                return Err(agh_dnsproxy::Error::new("DoQ response ID changed"));
            }
            let doh3_response = doh3.exchange(&concurrent_request).await?;
            if doh3_response.id != concurrent_request.id {
                return Err(agh_dnsproxy::Error::new("DoH3 response ID changed"));
            }
            Ok::<(), agh_dnsproxy::Error>(())
        }));
    }
    for exchange in exchanges {
        exchange.await??;
    }
    second.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn dot_and_doh_http1_http2_upstreams_restore_ids() -> Result<(), Box<dyn Error>> {
    let observed_id = Arc::new(AtomicUsize::new(usize::MAX));
    let proxy = Arc::new(Proxy::new(Config {
        upstreams: vec![Arc::new(RecordedEcho(observed_id.clone()))],
        ..Config::default()
    })?);
    let listeners = proxy
        .listen(ListenerConfig {
            tls: vec!["127.0.0.1:0".parse()?],
            https: vec!["127.0.0.1:0".parse()?],
            tls_config: Some(Arc::new(server_tls()?)),
            ..ListenerConfig::default()
        })
        .await?;
    let mut request = Msg::default();
    request.set_question(b"example.test.".to_vec(), TYPE_A);
    request.id = 0x5678;

    let dot = DotUpstream::new(
        listeners.tls[0],
        "dns.example.com",
        client_tls(b"")?,
        std::time::Duration::from_secs(2),
    );
    let response = dot.exchange(&request).await?;
    assert_eq!(response.id, request.id);
    assert_eq!(response.question, request.question);

    for version in [DohVersion::Auto, DohVersion::Http1, DohVersion::Http2] {
        let doh = DohUpstream::new(
            listeners.https[0],
            "dns.example.com",
            "/dns-query",
            client_tls(b"")?,
            version,
            std::time::Duration::from_secs(2),
        );
        let response = doh.exchange(&request).await?;
        assert_eq!(response.id, request.id);
        assert_eq!(response.question, request.question);
        assert_eq!(observed_id.load(Ordering::Relaxed), 0);
    }

    listeners.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn doh_auto_falls_back_to_http1_when_server_offers_only_http1() -> Result<(), Box<dyn Error>>
{
    let proxy = Arc::new(Proxy::new(Config {
        upstreams: vec![Arc::new(Echo)],
        ..Config::default()
    })?);
    let mut tls = server_tls()?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listeners = proxy
        .listen(ListenerConfig {
            https: vec!["127.0.0.1:0".parse()?],
            tls_config: Some(Arc::new(tls)),
            ..ListenerConfig::default()
        })
        .await?;
    let upstream = DohUpstream::new(
        listeners.https[0],
        "dns.example.com",
        "/dns-query",
        client_tls(b"")?,
        DohVersion::Auto,
        std::time::Duration::from_secs(2),
    );
    let mut request = Msg::default();
    request.set_question(b"fallback.example.test.".to_vec(), TYPE_A);
    request.id = 0x789a;
    let response = upstream.exchange(&request).await?;
    assert_eq!(response.id, request.id);
    assert_eq!(response.question, request.question);
    listeners.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn doh_upstream_deadlines_a_stalled_tls_handshake() -> Result<(), Box<dyn Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let target = listener.local_addr()?;
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        if let Ok((_stream, _address)) = listener.accept().await {
            let _ = accepted_tx.send(());
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });
    let upstream = DohUpstream::new(
        target,
        "dns.example.com",
        "/dns-query",
        client_tls(b"")?,
        DohVersion::Auto,
        std::time::Duration::from_millis(50),
    );
    let mut request = Msg::default();
    request.set_question(b"stalled.example.test.".to_vec(), TYPE_A);
    let started = tokio::time::Instant::now();
    let error = upstream.exchange(&request).await.unwrap_err();
    accepted_rx.await?;
    assert!(error.to_string().contains("i/o timeout"));
    assert!(started.elapsed() < std::time::Duration::from_millis(500));
    peer.abort();
    Ok(())
}

#[tokio::test]
async fn doh_race_falls_back_between_http2_and_http3() -> Result<(), Box<dyn Error>> {
    let h2_id = Arc::new(AtomicUsize::new(usize::MAX));
    let h2_proxy = Arc::new(Proxy::new(Config {
        upstreams: vec![Arc::new(RecordedEcho(h2_id.clone()))],
        ..Config::default()
    })?);
    let h2_listeners = h2_proxy
        .listen(ListenerConfig {
            https: vec!["127.0.0.1:0".parse()?],
            tls_config: Some(Arc::new(server_tls()?)),
            ..ListenerConfig::default()
        })
        .await?;
    let h2_race = DohRaceUpstream::new(
        h2_listeners.https[0],
        "dns.example.com",
        "/dns-query",
        client_tls(b"")?,
        std::time::Duration::from_secs(2),
    )?;
    let mut request = Msg::default();
    request.set_question(b"race-h2.example.test.".to_vec(), TYPE_A);
    request.id = 0x7a01;
    let response = h2_race.exchange(&request).await?;
    assert_eq!(response.id, request.id);
    assert_eq!(h2_id.load(Ordering::Relaxed), 0);
    h2_listeners.shutdown().await;

    let h3_id = Arc::new(AtomicUsize::new(usize::MAX));
    let h3_proxy = Arc::new(Proxy::new(Config {
        upstreams: vec![Arc::new(RecordedEcho(h3_id.clone()))],
        ..Config::default()
    })?);
    let h3_listeners = h3_proxy
        .listen(ListenerConfig {
            https3: vec!["127.0.0.1:0".parse()?],
            tls_config: Some(Arc::new(server_tls()?)),
            ..ListenerConfig::default()
        })
        .await?;
    let h3_race = DohRaceUpstream::new(
        h3_listeners.https3[0],
        "dns.example.com",
        "/dns-query",
        client_tls(b"")?,
        std::time::Duration::from_secs(2),
    )?;
    request.set_question(b"race-h3.example.test.".to_vec(), TYPE_A);
    request.id = 0x7a02;
    let response = h3_race.exchange(&request).await?;
    assert_eq!(response.id, request.id);
    assert_eq!(h3_id.load(Ordering::Relaxed), 0);
    h3_listeners.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn doh_race_handles_concurrent_requests_and_server_restart() -> Result<(), Box<dyn Error>> {
    let address = reserve_tcp_udp_address()?;
    let observed_id = Arc::new(AtomicUsize::new(usize::MAX));
    let proxy = Arc::new(Proxy::new(Config {
        upstreams: vec![Arc::new(RecordedEcho(observed_id.clone()))],
        ..Config::default()
    })?);
    let tls = Arc::new(server_tls()?);
    let first = proxy
        .listen(ListenerConfig {
            https: vec![address],
            https3: vec![address],
            tls_config: Some(tls.clone()),
            ..ListenerConfig::default()
        })
        .await?;
    let upstream = Arc::new(DohRaceUpstream::new(
        address,
        "dns.example.com",
        "/dns-query",
        client_tls(b"")?,
        std::time::Duration::from_secs(2),
    )?);

    let mut exchanges = Vec::new();
    for index in 0..8_u16 {
        let upstream = Arc::clone(&upstream);
        exchanges.push(tokio::spawn(async move {
            let mut request = Msg::default();
            request.set_question(b"race-both.example.test.".to_vec(), TYPE_A);
            request.id = 0x7b00 + index;
            let response = upstream.exchange(&request).await?;
            if response.id != request.id {
                return Err(agh_dnsproxy::Error::new("DoH race response ID changed"));
            }
            Ok::<(), agh_dnsproxy::Error>(())
        }));
    }
    for exchange in exchanges {
        exchange.await??;
    }
    first.shutdown().await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let second = proxy
        .listen(ListenerConfig {
            https: vec![address],
            https3: vec![address],
            tls_config: Some(tls),
            ..ListenerConfig::default()
        })
        .await?;

    let mut exchanges = Vec::new();
    for index in 0..8_u16 {
        let upstream = Arc::clone(&upstream);
        exchanges.push(tokio::spawn(async move {
            let mut request = Msg::default();
            request.set_question(b"race-restart.example.test.".to_vec(), TYPE_A);
            request.id = 0x7c00 + index;
            let response = upstream.exchange(&request).await?;
            if response.id != request.id {
                return Err(agh_dnsproxy::Error::new(
                    "DoH race restart response ID changed",
                ));
            }
            Ok::<(), agh_dnsproxy::Error>(())
        }));
    }
    for exchange in exchanges {
        exchange.await??;
    }
    assert_eq!(observed_id.load(Ordering::Relaxed), 0);
    second.shutdown().await;
    Ok(())
}
