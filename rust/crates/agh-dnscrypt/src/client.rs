//! DNSCrypt client with certificate discovery over UDP or TCP.

use std::{net::SocketAddr, time::Duration};

use agh_dnsmsg::{Msg, RData, TYPE_TXT};
use tokio::{
    net::{TcpStream, UdpSocket, lookup_host},
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{Certificate, Error, Stamp, StampProtocol, Transport, framing, packet};

/// An established DNSCrypt client session.
#[derive(Clone, Debug)]
pub struct Client {
    certificate: Certificate,
    client_public: [u8; 32],
    shared_key: [u8; 32],
    resolver_address: SocketAddr,
    transport: Transport,
    udp_size: usize,
    request_timeout: Duration,
}

impl Client {
    /// Fetches and verifies the resolver certificate from a DNSCrypt stamp.
    pub async fn connect(
        stamp: &Stamp,
        transport: Transport,
        udp_size: usize,
        request_timeout: Duration,
    ) -> Result<Self, Error> {
        timeout(
            request_timeout,
            Self::connect_inner(stamp, transport, udp_size, request_timeout),
        )
        .await
        .map_err(|_| Error::msg("connecting to dnscrypt resolver: timed out"))?
    }

    async fn connect_inner(
        stamp: &Stamp,
        transport: Transport,
        udp_size: usize,
        request_timeout: Duration,
    ) -> Result<Self, Error> {
        if stamp.protocol != StampProtocol::DnsCrypt {
            return Err(Error::msg("invalid stamp"));
        }
        let provider = std::str::from_utf8(&stamp.provider)
            .map_err(|e| Error::msg(format!("invalid provider name: {e}")))?;
        let provider_name = if provider.ends_with('.') {
            provider.to_owned()
        } else {
            format!("{provider}.")
        };
        let address_text = std::str::from_utf8(&stamp.address)
            .map_err(|e| Error::msg(format!("invalid server address: {e}")))?;
        let resolver_addresses = lookup_host(address_text)
            .await
            .map_err(|e| Error::msg(format!("resolving server address: {e}")))?
            .collect::<Vec<_>>();
        if resolver_addresses.is_empty() {
            return Err(Error::msg("resolving server address: no addresses"));
        }
        let provider_key: Option<[u8; 32]> = stamp.public_key.as_slice().try_into().ok();

        let mut query = Msg::default();
        query.set_question(provider_name.as_bytes().to_vec(), TYPE_TXT);
        let query = query
            .pack()
            .map_err(|e| Error::msg(format!("packing dns query: {e}")))?;
        let (resolver_address, response) =
            exchange_plain_any(resolver_addresses, transport, &query, 1252).await?;
        let response = Msg::unpack(&response)
            .map_err(|e| Error::msg(format!("unpacking certificate response: {e}")))?;
        if response.rcode != 0 {
            return Err(Error::msg("failed to fetch dnscrypt certificate"));
        }
        let now = unix_now()?;
        let certificate = provider_key
            .and_then(|key| select_certificate(&response.answer, &key, now))
            .ok_or_else(|| {
                Error::msg(format!(
                    "no valid txt records for provider {provider_name:?}"
                ))
            })?;
        let mut client_secret = [0; 32];
        getrandom::fill(&mut client_secret)
            .map_err(|e| Error::msg(format!("generating client key: {e}")))?;
        let client_public = PublicKey::from(&StaticSecret::from(client_secret)).to_bytes();
        let shared_key = packet::derive_shared_key(
            certificate.construction,
            &client_secret,
            &certificate.resolver_public,
        )?;

        Ok(Self {
            certificate,
            client_public,
            shared_key,
            resolver_address,
            transport,
            udp_size: udp_size.clamp(512, u16::MAX as usize),
            request_timeout,
        })
    }

    /// The verified certificate selected by `connect`.
    pub fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// Encrypts, sends, authenticates, and decodes one DNS query.
    pub async fn exchange(&self, query: &Msg) -> Result<Msg, Error> {
        let dns_packet = query
            .pack()
            .map_err(|e| Error::msg(format!("packing dns message: {e}")))?;
        let (encrypted, context) = packet::encrypt_query_with_shared(
            self.certificate.construction,
            &self.certificate.client_magic,
            &self.client_public,
            &self.shared_key,
            &dns_packet,
        )?;
        let response = timeout(
            self.request_timeout,
            exchange_encrypted(
                self.resolver_address,
                self.transport,
                &encrypted,
                self.udp_size,
            ),
        )
        .await
        .map_err(|_| Error::msg("exchanging: timed out"))??;
        let dns_packet = packet::decrypt_response(
            self.certificate.construction,
            &context.shared_key,
            &context.client_nonce,
            &response,
        )?;
        Msg::unpack(&dns_packet).map_err(|e| Error::msg(format!("unpacking dns response: {e}")))
    }
}

fn unix_now() -> Result<u64, Error> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|e| Error::msg(format!("getting system time: {e}")))
}

fn select_certificate(
    records: &[agh_dnsmsg::Record],
    provider_key: &[u8; 32],
    now: u64,
) -> Option<Certificate> {
    let mut selected = None;
    for record in records {
        let RData::Txt(parts) = &record.data else {
            continue;
        };
        let bytes = unpack_txt_string(&parts.concat());
        let Ok(current) = Certificate::decode(&bytes) else {
            continue;
        };
        if current.validate_at(provider_key, now).is_err() {
            continue;
        }
        if selected.as_ref().is_none_or(|previous: &Certificate| {
            current.serial > previous.serial
                || (current.serial == previous.serial
                    && current.construction as u16 > previous.construction as u16)
        }) {
            selected = Some(current);
        }
    }
    selected
}

pub(crate) fn unpack_txt_string(value: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        if value[i] != b'\\' {
            output.push(value[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i == value.len() {
            break;
        }
        if i + 2 < value.len() && value[i..i + 3].iter().all(u8::is_ascii_digit) {
            let number = u16::from(value[i] - b'0') * 100
                + u16::from(value[i + 1] - b'0') * 10
                + u16::from(value[i + 2] - b'0');
            output.push(number as u8);
            i += 3;
            continue;
        }
        output.push(match value[i] {
            b't' => b'\t',
            b'r' => b'\r',
            b'n' => b'\n',
            other => other,
        });
        i += 1;
    }
    output
}

enum PlainConnection {
    Udp(UdpSocket),
    Tcp(TcpStream),
}

async fn connect_plain(
    address: SocketAddr,
    transport: Transport,
) -> Result<PlainConnection, Error> {
    match transport {
        Transport::Udp => {
            let socket = UdpSocket::bind(if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })
            .await
            .map_err(|e| Error::msg(format!("binding udp socket: {e}")))?;
            socket
                .connect(address)
                .await
                .map_err(|e| Error::msg(format!("connecting udp socket: {e}")))?;
            Ok(PlainConnection::Udp(socket))
        }
        Transport::Tcp => TcpStream::connect(address)
            .await
            .map(PlainConnection::Tcp)
            .map_err(|e| Error::msg(format!("connecting tcp: {e}"))),
    }
}

async fn exchange_plain(
    connection: PlainConnection,
    query: &[u8],
    udp_size: usize,
) -> Result<Vec<u8>, Error> {
    match connection {
        PlainConnection::Udp(socket) => {
            socket
                .send(query)
                .await
                .map_err(|e| Error::msg(format!("sending dns query: {e}")))?;
            let mut response = vec![0; udp_size.clamp(512, u16::MAX as usize)];
            let size = socket
                .recv(&mut response)
                .await
                .map_err(|e| Error::msg(format!("reading dns response: {e}")))?;
            response.truncate(size);
            Ok(response)
        }
        PlainConnection::Tcp(mut stream) => {
            framing::write_tcp_frame(&mut stream, query).await?;
            framing::read_tcp_frame(&mut stream).await
        }
    }
}

async fn exchange_plain_any(
    addresses: impl IntoIterator<Item = SocketAddr>,
    transport: Transport,
    query: &[u8],
    udp_size: usize,
) -> Result<(SocketAddr, Vec<u8>), Error> {
    let mut last_error = None;
    for address in addresses {
        match connect_plain(address, transport).await {
            Ok(connection) => {
                return exchange_plain(connection, query, udp_size)
                    .await
                    .map(|response| (address, response));
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| Error::msg("resolving server address: no addresses")))
}

async fn exchange_encrypted(
    address: SocketAddr,
    transport: Transport,
    query: &[u8],
    udp_size: usize,
) -> Result<Vec<u8>, Error> {
    match transport {
        Transport::Udp => {
            let socket = UdpSocket::bind(if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })
            .await
            .map_err(|e| Error::msg(format!("binding udp socket: {e}")))?;
            socket
                .connect(address)
                .await
                .map_err(|e| Error::msg(format!("connecting udp socket: {e}")))?;
            socket
                .send(query)
                .await
                .map_err(|e| Error::msg(format!("writing query: {e}")))?;
            let mut response = vec![0; udp_size.clamp(512, u16::MAX as usize)];
            let size = socket
                .recv(&mut response)
                .await
                .map_err(|e| Error::msg(format!("reading response: {e}")))?;
            response.truncate(size);
            Ok(response)
        }
        Transport::Tcp => {
            let mut stream = TcpStream::connect(address)
                .await
                .map_err(|e| Error::msg(format!("dialing: {e}")))?;
            framing::write_tcp_frame(&mut stream, query).await?;
            framing::read_tcp_frame(&mut stream).await
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use crate::{Construction, server::pack_txt_string};
    use agh_dnsmsg::{Record, TYPE_MX};

    fn signed_cert(
        serial: u32,
        construction: Construction,
        not_before: u32,
        not_after: u32,
        seed: &[u8; 32],
    ) -> Certificate {
        let mut certificate = Certificate {
            construction,
            signature: [0; 64],
            resolver_public: [serial as u8; 32],
            client_magic: *b"test-onl",
            serial,
            not_before,
            not_after,
        };
        certificate.sign(seed);
        certificate
    }

    #[test]
    fn txt_string_unescaping_matches_go() {
        assert_eq!(
            unpack_txt_string(br#"a\000\255\\\"\t\r\n\z\"#),
            vec![b'a', 0, 255, b'\\', b'"', b'\t', b'\r', b'\n', b'z']
        );
        assert_eq!(
            unpack_txt_string(br"\999\00a\"),
            vec![231, b'0', b'0', b'a']
        );
        assert_eq!(unpack_txt_string(b"trailing\\"), b"trailing");
    }

    #[test]
    fn certificate_selection_matches_go_priority_and_rejects_invalid_candidates() {
        let seed = [0x23; 32];
        let provider_key = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let now = 1_700_000_100;
        let cert = |serial, construction, before, after| {
            signed_cert(serial, construction, before, after, &seed)
        };
        let to_record = |certificate: &Certificate| {
            Record::new(
                b"2.dnscrypt-cert.example.test.".to_vec(),
                TYPE_TXT,
                60,
                RData::Txt(vec![pack_txt_string(&certificate.encode())]),
            )
        };
        let old = cert(
            5,
            Construction::XChaCha20Poly1305,
            1_700_000_000,
            1_700_000_200,
        );
        let high_serial = cert(
            7,
            Construction::XSalsa20Poly1305,
            1_700_000_000,
            1_700_000_200,
        );
        let same_serial_stronger = cert(
            7,
            Construction::XChaCha20Poly1305,
            1_700_000_000,
            1_700_000_200,
        );
        let expired = cert(
            99,
            Construction::XChaCha20Poly1305,
            1_699_999_000,
            1_700_000_000,
        );
        let mut bad_signature = old.clone();
        bad_signature.signature[0] ^= 1;
        let mut records = vec![Record::new(
            b"example.test.".to_vec(),
            TYPE_MX,
            60,
            RData::empty(TYPE_MX),
        )];
        records.extend([
            to_record(&old),
            to_record(&expired),
            to_record(&bad_signature),
            to_record(&high_serial),
            to_record(&same_serial_stronger),
        ]);

        let selected = select_certificate(&records, &provider_key, now).unwrap();
        assert_eq!(selected, same_serial_stronger);
        assert!(select_certificate(&records, &[0x99; 32], now).is_none());
        let malformed = [Record::new(
            b"example.test.".to_vec(),
            TYPE_TXT,
            60,
            RData::Txt(vec![b"not a certificate".to_vec()]),
        )];
        assert!(select_certificate(&malformed, &provider_key, now).is_none());
    }

    #[tokio::test]
    async fn connect_rejects_non_dnscrypt_stamp_before_network_io() {
        let stamp = Stamp {
            protocol: StampProtocol::Doh,
            properties: 0,
            address: b"127.0.0.1:5443".to_vec(),
            provider: b"example.test".to_vec(),
            public_key: vec![0; 32],
            hashes: vec![],
            path: b"/dns-query".to_vec(),
        };
        let error = Client::connect(&stamp, Transport::Udp, 512, Duration::from_millis(10))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "invalid stamp");
    }

    #[tokio::test]
    async fn plain_tcp_exchange_tries_each_resolved_candidate() {
        let unavailable = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unavailable_address = unavailable.local_addr().unwrap();
        drop(unavailable);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = framing::read_tcp_frame(&mut stream).await.unwrap();
            let query = Msg::unpack(&request).unwrap();
            let mut response = Msg::default();
            response.set_reply(&query);
            framing::write_tcp_frame(&mut stream, &response.pack().unwrap())
                .await
                .unwrap();
        });

        let mut query = Msg::default();
        query.set_question(b"candidate.example.test.".to_vec(), agh_dnsmsg::TYPE_A);
        let query = query.pack().unwrap();
        let (selected, response) =
            exchange_plain_any([unavailable_address, address], Transport::Tcp, &query, 1252)
                .await
                .unwrap();
        assert_eq!(selected, address);
        assert!(Msg::unpack(&response).unwrap().response);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn plain_tcp_exchange_does_not_retry_after_connected_candidate_fails() {
        let first_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_address = first_listener.local_addr().unwrap();
        let first_server = tokio::spawn(async move {
            let (mut stream, _) = first_listener.accept().await.unwrap();
            let _request = framing::read_tcp_frame(&mut stream).await.unwrap();
            // Closing after accepting and reading the request simulates a
            // failed certificate exchange on a successfully dialed candidate.
        });

        let second_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second_address = second_listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let second_server = tokio::spawn(async move {
            let (mut stream, _) = second_listener.accept().await.unwrap();
            let _ = accepted_tx.send(());
            let request = framing::read_tcp_frame(&mut stream).await.unwrap();
            let query = Msg::unpack(&request).unwrap();
            let mut response = Msg::default();
            response.set_reply(&query);
            framing::write_tcp_frame(&mut stream, &response.pack().unwrap())
                .await
                .unwrap();
        });

        let mut query = Msg::default();
        query.set_question(b"candidate.example.test.".to_vec(), agh_dnsmsg::TYPE_A);
        let query = query.pack().unwrap();
        let result = exchange_plain_any(
            [first_address, second_address],
            Transport::Tcp,
            &query,
            1252,
        )
        .await;
        first_server.await.unwrap();
        let second_was_contacted =
            tokio::time::timeout(Duration::from_millis(100), accepted_rx)
                .await
                .is_ok();
        second_server.abort();

        assert!(
            result.is_err(),
            "exchange should fail on the first dialed candidate"
        );
        assert!(
            !second_was_contacted,
            "a post-connect exchange error must not retry another address"
        );
    }

    #[tokio::test]
    async fn connect_timeout_covers_tcp_certificate_exchange() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = framing::read_tcp_frame(&mut stream).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let stamp = Stamp {
            protocol: StampProtocol::DnsCrypt,
            properties: 0,
            address: address.to_string().into_bytes(),
            provider: b"2.dnscrypt-cert.example.test".to_vec(),
            public_key: vec![0; 32],
            hashes: vec![],
            path: vec![],
        };
        let started = std::time::Instant::now();
        let error = Client::connect(&stamp, Transport::Tcp, 512, Duration::from_millis(100))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "connecting to dnscrypt resolver: timed out"
        );
        assert!(started.elapsed() < Duration::from_millis(500));
        server.abort();
    }
}
