//! ClientID behavior through the real encrypted DNS listeners.
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use std::error::Error;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use agh_dnsforward::{Config, ServerName};
use agh_dnsmsg::{Msg, RCODE_REFUSED, RCODE_SERVER_FAILURE, RCODE_SUCCESS, TYPE_A};
use agh_dnsproxy::{ListenerConfig, Listeners, Protocol};
use quinn::{Endpoint, crypto::rustls::QuicClientConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName as TlsServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde_json::{Value, json};
use support::{FakeFilter, World, stub, world_with};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

type TestError = Box<dyn Error + Send + Sync>;

const SERVER_NAME: &str = "dns.example.test";
const BLOCKED_CLIENT: &str = "kid.dns.example.test";
const WRONG_SERVER_NAME: &str = "wrong.example.net";

#[derive(Debug)]
struct TestVerifier;

impl ServerCertVerifier for TestVerifier {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &TlsServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // The fixture certificate has a different DNS name from these test SNIs.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            signature,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            signature,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn query() -> Result<Msg, TestError> {
    let mut message = Msg::default();
    message.set_question(b"a.example.test.".to_vec(), TYPE_A);
    message.id = 0x1234;
    Ok(message)
}

async fn world() -> World {
    let config = Config {
        server_name: ServerName {
            name: SERVER_NAME.into(),
            strict: true,
        },
        disallowed_clients: vec!["kid".into()],
        ..Config::default()
    };
    let filter = Arc::new(FakeFilter::new(
        &json!({
            "protection_enabled": true,
            "filtering_enabled": true,
            "blocking_mode": "default",
            "blocking_ipv4": "198.51.100.123",
            "blocking_ipv6": "2001:db8::123",
            "user_rules": [],
        }),
        &Value::Null,
    ));
    let upstream = stub(json!([{"host": "a.example.test", "a": ["192.0.2.77"]}])).await;
    world_with(config, upstream, filter, |_| {})
}

fn server_tls() -> Result<rustls::ServerConfig, TestError> {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../agh-dnsproxy/tests/testdata");
    let certificates = CertificateDer::pem_file_iter(testdata.join("transport-leaf-cert.pem"))?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(testdata.join("transport-leaf-key.pem"))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certificates, key)?)
}

fn client_tls(alpn: &[u8]) -> Result<ClientConfig, TestError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestVerifier))
        .with_no_client_auth();
    if !alpn.is_empty() {
        config.alpn_protocols = vec![alpn.to_vec()];
    }
    Ok(config)
}

async fn listeners(w: &World, protocols: &[Protocol]) -> Result<Listeners, TestError> {
    let address = || -> Result<SocketAddr, TestError> { Ok("127.0.0.1:0".parse()?) };
    let mut config = ListenerConfig {
        tls_config: Some(Arc::new(server_tls()?)),
        ..ListenerConfig::default()
    };
    if protocols.contains(&Protocol::Tls) {
        config.tls.push(address()?);
    }
    if protocols.contains(&Protocol::Https) {
        config.https.push(address()?);
    }
    if protocols.contains(&Protocol::Quic) {
        config.doq.push(address()?);
    }
    Ok(w.proxy.listen(config).await?)
}

async fn dot_exchange(address: SocketAddr, sni: &str) -> Result<Msg, TestError> {
    let tcp = TcpStream::connect(address).await?;
    let name = TlsServerName::try_from(sni.to_owned())?;
    let mut stream = TlsConnector::from(Arc::new(client_tls(&[])?))
        .connect(name, tcp)
        .await?;
    let wire = query()?.pack()?;
    stream.write_u16(u16::try_from(wire.len())?).await?;
    stream.write_all(&wire).await?;
    let size = usize::from(stream.read_u16().await?);
    let mut packet = vec![0; size];
    stream.read_exact(&mut packet).await?;
    Ok(Msg::unpack(&packet)?)
}

async fn doh_exchange(address: SocketAddr, sni: &str, host: &str) -> Result<Msg, TestError> {
    doh_exchange_path(address, sni, host, "/dns-query").await
}

async fn doh_exchange_path(
    address: SocketAddr,
    sni: &str,
    host: &str,
    path: &str,
) -> Result<Msg, TestError> {
    let tcp = TcpStream::connect(address).await?;
    let name = TlsServerName::try_from(sni.to_owned())?;
    let mut stream = TlsConnector::from(Arc::new(client_tls(b"http/1.1")?))
        .connect(name, tcp)
        .await?;
    let wire = query()?.pack()?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        wire.len(),
    );
    stream.write_all(request.as_bytes()).await?;
    stream.write_all(&wire).await?;

    let mut reader = BufReader::new(stream);
    let mut headers = Vec::new();
    loop {
        headers.push(reader.read_u8().await?);
        if headers.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let headers_text = String::from_utf8(headers)?;
    assert!(headers_text.starts_with("HTTP/1.1 200 "), "{headers_text}");
    let content_length = headers_text
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .ok_or("DoH response has no Content-Length")?;
    let mut packet = vec![0; content_length];
    reader.read_exact(&mut packet).await?;
    Ok(Msg::unpack(&packet)?)
}

async fn doq_exchange(address: SocketAddr, sni: &str) -> Result<Msg, TestError> {
    let tls = QuicClientConfig::try_from(client_tls(b"doq")?)?;
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(tls)));
    let connection = endpoint.connect(address, sni)?.await?;
    let (mut send, mut recv) = connection.open_bi().await?;
    let wire = query()?.pack()?;
    send.write_u16(u16::try_from(wire.len())?).await?;
    send.write_all(&wire).await?;
    send.finish()?;
    let size = usize::from(recv.read_u16().await?);
    let mut packet = vec![0; size];
    recv.read_exact(&mut packet).await?;
    connection.close(0u32.into(), b"test complete");
    endpoint.wait_idle().await;
    Ok(Msg::unpack(&packet)?)
}

#[tokio::test]
async fn dot_listener_uses_sni_for_client_id_and_strict_sni() -> Result<(), TestError> {
    let w = world().await;
    let listeners = listeners(&w, &[Protocol::Tls]).await?;
    let address = listeners.tls[0];

    assert_eq!(
        dot_exchange(address, BLOCKED_CLIENT).await?.rcode,
        RCODE_REFUSED
    );
    assert_eq!(
        dot_exchange(address, WRONG_SERVER_NAME).await?.rcode,
        RCODE_SERVER_FAILURE
    );

    listeners.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn doh_listener_uses_tls_sni_before_host_for_client_id() -> Result<(), TestError> {
    let w = world().await;
    let listeners = listeners(&w, &[Protocol::Https]).await?;
    let address = listeners.https[0];

    assert_eq!(
        doh_exchange(address, BLOCKED_CLIENT, SERVER_NAME)
            .await?
            .rcode,
        RCODE_REFUSED
    );
    assert_eq!(
        doh_exchange(address, WRONG_SERVER_NAME, SERVER_NAME)
            .await?
            .rcode,
        RCODE_SERVER_FAILURE
    );
    let response = doh_exchange(address, SERVER_NAME, BLOCKED_CLIENT).await?;
    assert_eq!(response.rcode, RCODE_SUCCESS);
    assert_eq!(response.answer.len(), 1);

    listeners.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn doh_listener_uses_default_path_client_id() -> Result<(), TestError> {
    let w = world().await;
    let listeners = listeners(&w, &[Protocol::Https]).await?;
    let response = doh_exchange_path(
        listeners.https[0],
        SERVER_NAME,
        SERVER_NAME,
        "/dns-query/kid",
    )
    .await?;
    assert_eq!(response.rcode, RCODE_REFUSED);

    listeners.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn doh_listener_does_not_use_client_id_from_unmatched_trailing_slash_path()
-> Result<(), TestError> {
    let w = world().await;
    let listeners = listeners(&w, &[Protocol::Https]).await?;
    let response = doh_exchange_path(
        listeners.https[0],
        SERVER_NAME,
        SERVER_NAME,
        "/dns-query/kid/",
    )
    .await?;
    assert_eq!(response.rcode, RCODE_SUCCESS);

    listeners.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn doq_listener_uses_sni_for_client_id_and_strict_sni() -> Result<(), TestError> {
    let w = world().await;
    let listeners = listeners(&w, &[Protocol::Quic]).await?;
    let address = listeners.doq[0];

    assert_eq!(
        doq_exchange(address, BLOCKED_CLIENT).await?.rcode,
        RCODE_REFUSED
    );
    assert_eq!(
        doq_exchange(address, WRONG_SERVER_NAME).await?.rcode,
        RCODE_SERVER_FAILURE
    );

    listeners.shutdown().await;
    Ok(())
}
