//! DNSCrypt client with certificate discovery over UDP or TCP.

use std::{net::SocketAddr, time::Duration};

use agh_dnsmsg::{Msg, RData, TYPE_TXT};
use tokio::{
    net::{TcpStream, UdpSocket, lookup_host},
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{Certificate, Error, Stamp, StampProtocol, Transport, framing, packet};

const MIN_UDP_SIZE: usize = 512;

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
    ///
    /// `udp_size` limits encrypted UDP queries and responses; 0 means 512, as
    /// does Go's DNSCrypt upstream.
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
            .map_err(|e| fetching_cert(Error::msg(format!("resolving server address: {e}"))))?
            .collect::<Vec<_>>();
        if resolver_addresses.is_empty() {
            return Err(fetching_cert(Error::msg(
                "resolving server address: no addresses",
            )));
        }
        let provider_key: Option<[u8; 32]> = stamp.public_key.as_slice().try_into().ok();

        let mut query = Msg::default();
        query.set_question(provider_name.as_bytes().to_vec(), TYPE_TXT);
        let mut id = [0; 2];
        getrandom::fill(&mut id).map_err(|e| Error::msg(format!("generating query id: {e}")))?;
        query.id = u16::from_ne_bytes(id);
        query.recursion_desired = true;
        let query = query
            .pack()
            .map_err(|e| Error::msg(format!("packing dns query: {e}")))?;
        let (resolver_address, response) =
            exchange_plain_any(resolver_addresses, transport, &query, 1252)
                .await
                .map_err(fetching_cert)?;
        if response.rcode != 0 {
            return Err(fetching_cert(Error::msg(
                "failed to fetch dnscrypt certificate",
            )));
        }
        let now = unix_now()?;
        let certificate = provider_key
            .and_then(|key| select_certificate(&response.answer, &key, now))
            .ok_or_else(|| {
                fetching_cert(Error::msg(format!(
                    "no valid txt records for provider {provider_name:?}"
                )))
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
            udp_size: if udp_size == 0 {
                MIN_UDP_SIZE
            } else {
                udp_size.min(u16::MAX as usize)
            },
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
        let max_query_size = match self.transport {
            Transport::Udp => self.udp_size,
            Transport::Tcp => u16::MAX as usize,
        };
        if encrypted.len() > max_query_size {
            return Err(Error::msg(
                "exchanging: encrypting: dnscrypt query is too large",
            ));
        }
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
        )
        .map_err(|error| {
            Error::wrap(
                format!("exchanging: decrypting response: decrypting server response: {error}"),
                error,
            )
        })?;
        Msg::unpack(&dns_packet).map_err(|e| Error::msg(format!("unpacking dns response: {e}")))
    }
}

fn unix_now() -> Result<u64, Error> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|e| Error::msg(format!("getting system time: {e}")))
}

fn fetching_cert(error: Error) -> Error {
    Error::wrap(format!("fetching cert: {error}"), error)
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

/// Sends the certificate query and returns the response carrying its ID. As
/// `miekg/dns`, UDP skips other IDs and TCP fails on them.
async fn exchange_plain(
    connection: PlainConnection,
    query: &[u8],
    udp_size: usize,
) -> Result<Msg, Error> {
    match connection {
        PlainConnection::Udp(socket) => {
            socket
                .send(query)
                .await
                .map_err(|e| Error::msg(format!("sending dns query: {e}")))?;
            let mut response = vec![0; udp_size];
            loop {
                let size = socket
                    .recv(&mut response)
                    .await
                    .map_err(|e| Error::msg(format!("reading dns response: {e}")))?;
                let message = unpack_response(&response[..size])?;
                if message.id.to_be_bytes() == query[..2] {
                    return Ok(message);
                }
            }
        }
        PlainConnection::Tcp(mut stream) => {
            framing::write_tcp_frame(&mut stream, query).await?;
            let message = unpack_response(&framing::read_tcp_frame(&mut stream).await?)?;
            if message.id.to_be_bytes() != query[..2] {
                return Err(Error::msg("dns: id mismatch"));
            }
            Ok(message)
        }
    }
}

fn unpack_response(packet: &[u8]) -> Result<Msg, Error> {
    Msg::unpack(packet).map_err(|e| Error::msg(format!("unpacking certificate response: {e}")))
}

async fn exchange_plain_any(
    addresses: impl IntoIterator<Item = SocketAddr>,
    transport: Transport,
    query: &[u8],
    udp_size: usize,
) -> Result<(SocketAddr, Msg), Error> {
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
            let mut response = vec![0; udp_size];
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
        assert!(response.response);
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
        let second_was_contacted = tokio::time::timeout(Duration::from_millis(100), accepted_rx)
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

    const SEED: [u8; 32] = [0x23; 32];
    const RESOLVER_SECRET: [u8; 32] = [0x31; 32];

    /// A UDP resolver that answers the certificate query, first with a reply
    /// carrying a foreign ID when `spoof` is set.
    async fn cert_server(spoof: bool, only_spoof: bool) -> Stamp {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let mut certificate = Certificate {
            construction: Construction::XSalsa20Poly1305,
            signature: [0; 64],
            resolver_public: PublicKey::from(&StaticSecret::from(RESOLVER_SECRET)).to_bytes(),
            client_magic: *b"test-onl",
            serial: 1,
            not_before: 1,
            not_after: u32::MAX,
        };
        let public_key = certificate.sign(&SEED);
        tokio::spawn(async move {
            let mut buffer = [0; 1536];
            loop {
                let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let Ok(query) = Msg::unpack(&buffer[..size]) else {
                    continue;
                };
                assert!(query.recursion_desired);
                let mut response = Msg::default();
                response.set_reply(&query);
                response.answer.push(Record::new(
                    query.question[0].name.clone(),
                    TYPE_TXT,
                    60,
                    RData::Txt(vec![pack_txt_string(&certificate.encode())]),
                ));
                if spoof {
                    let mut foreign = response.clone();
                    foreign.id = query.id.wrapping_add(1);
                    foreign.rcode = 2;
                    socket
                        .send_to(&foreign.pack().unwrap(), peer)
                        .await
                        .unwrap();
                }
                if !only_spoof {
                    socket
                        .send_to(&response.pack().unwrap(), peer)
                        .await
                        .unwrap();
                }
            }
        });
        Stamp {
            protocol: StampProtocol::DnsCrypt,
            properties: 0,
            address: address.to_string().into_bytes(),
            provider: b"2.dnscrypt-cert.example.test".to_vec(),
            public_key: public_key.to_vec(),
            hashes: vec![],
            path: vec![],
        }
    }

    #[tokio::test]
    async fn certificate_reply_with_a_foreign_id_is_ignored() {
        let stamp = cert_server(true, false).await;
        Client::connect(&stamp, Transport::Udp, 0, Duration::from_secs(1))
            .await
            .unwrap();
        let stamp = cert_server(true, true).await;
        let error = Client::connect(&stamp, Transport::Udp, 0, Duration::from_millis(200))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "connecting to dnscrypt resolver: timed out"
        );
    }

    #[tokio::test]
    async fn query_over_the_udp_size_is_too_large() {
        let stamp = cert_server(false, false).await;
        let mut query = Msg::default();
        query.set_question(b"large.example.test.".to_vec(), agh_dnsmsg::TYPE_A);
        // The smallest encrypted query is above 300 bytes; Go uses the
        // configured size as is, and 512 only when it is zero.
        for udp_size in [300, 0] {
            let client =
                Client::connect(&stamp, Transport::Udp, udp_size, Duration::from_millis(200))
                    .await
                    .unwrap();
            if udp_size == 0 {
                query.question[0].name = [b"abcdefgh.".repeat(27), b"test.".to_vec()].concat();
                query.question = vec![query.question[0].clone(); 2];
            }
            assert_eq!(
                client.exchange(&query).await.unwrap_err().to_string(),
                "exchanging: encrypting: dnscrypt query is too large",
                "udp_size {udp_size}"
            );
        }
    }
}
