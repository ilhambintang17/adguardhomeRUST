//! Local DNSCrypt resolver over UDP or TCP.

use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};

use agh_dnsmsg::{Msg, RCODE_SERVER_FAILURE, RData, Record, TYPE_TXT};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{Certificate, Error, Transport, framing, packet, udp};

type Handler<F> = Arc<F>;

const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(8);

/// A DNSCrypt resolver configured with its signed certificate and resolver key.
#[derive(Clone, Debug)]
pub struct Resolver {
    provider: String,
    certificate: Certificate,
    resolver_secret: [u8; 32],
}

impl Resolver {
    /// Creates a resolver. The certificate's public key must match `resolver_secret`.
    pub fn new(
        provider: impl Into<String>,
        certificate: Certificate,
        resolver_secret: [u8; 32],
    ) -> Result<Self, Error> {
        let provider = provider.into();
        if provider.is_empty() {
            return Err(Error::msg("invalid server configuration"));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::msg("invalid server configuration"))?
            .as_secs();
        if !certificate.verify_date_at(now) {
            return Err(Error::msg("cert has invalid ts-start or ts-end"));
        }
        let secret = StaticSecret::from(resolver_secret);
        if PublicKey::from(&secret).to_bytes() != certificate.resolver_public {
            return Err(Error::msg("resolver secret key does not match certificate"));
        }
        Ok(Self {
            provider,
            certificate,
            resolver_secret,
        })
    }

    /// Binds a local UDP or TCP socket and starts serving DNSCrypt requests.
    ///
    /// The handler returns the response, `None` to send nothing (the TCP
    /// connection stays open), or an error to answer SERVFAIL.
    pub async fn start<F, Fut>(
        self,
        address: SocketAddr,
        transport: Transport,
        handler: F,
    ) -> Result<RunningServer, Error>
    where
        F: Fn(Msg, SocketAddr) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Option<Msg>, Error>> + Send + 'static,
    {
        let inner = Arc::new(self);
        let handler = Arc::new(handler);
        let (stop, stopped) = oneshot::channel();
        let (local_addr, task) = match transport {
            Transport::Udp => {
                let socket = UdpSocket::bind(address)
                    .await
                    .map_err(|e| Error::msg(format!("listening udp: {e}")))?;
                let local_addr = socket
                    .local_addr()
                    .map_err(|e| Error::msg(format!("getting udp address: {e}")))?;
                if local_addr.ip().is_unspecified() {
                    udp::keep_destination(&socket, local_addr)
                        .map_err(|e| Error::msg(format!("configuring udp socket: {e}")))?;
                }
                let task = tokio::spawn(serve_udp(Arc::new(socket), inner, handler, stopped));
                (local_addr, task)
            }
            Transport::Tcp => {
                let listener = TcpListener::bind(address)
                    .await
                    .map_err(|e| Error::msg(format!("listening tcp: {e}")))?;
                let local_addr = listener
                    .local_addr()
                    .map_err(|e| Error::msg(format!("getting tcp address: {e}")))?;
                let task = tokio::spawn(serve_tcp(listener, inner, handler, stopped));
                (local_addr, task)
            }
        };
        Ok(RunningServer {
            local_addr,
            stop: Some(stop),
            task: Some(task),
        })
    }
}

/// A running resolver. Dropping it stops the listener and aborts its handlers.
pub struct RunningServer {
    local_addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl RunningServer {
    /// The address selected by the operating system.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops reading, then waits for the handlers that are already running.
    /// Their TCP replies are still sent; the UDP socket is closed at once, so
    /// their UDP replies are lost, as in Go. Dropping the returned future
    /// leaves the handlers to finish on their own, so a deadline can be set
    /// with a timeout.
    pub async fn shutdown(mut self) -> Result<(), Error> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.await
                .map_err(|e| Error::msg(format!("joining dnscrypt server: {e}")))?;
        }
        Ok(())
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn serve_udp<F, Fut>(
    socket: Arc<UdpSocket>,
    resolver: Arc<Resolver>,
    handler: Handler<F>,
    mut stopped: oneshot::Receiver<()>,
) where
    F: Fn(Msg, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Option<Msg>, Error>> + Send + 'static,
{
    let Ok(bound) = socket.local_addr() else {
        return;
    };
    let wildcard = bound.ip().is_unspecified();
    let mut workers = JoinSet::new();
    let mut buffer = vec![0; 1252];
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            Some(_) = workers.join_next(), if !workers.is_empty() => {},
            received = udp::receive(&socket, &mut buffer, wildcard) => {
                let Ok((size, peer, source)) = received else { break };
                if size < 17 { continue; }
                let packet = buffer[..size].to_vec();
                // Workers must not keep the socket open after a shutdown.
                let socket = Arc::downgrade(&socket);
                let resolver = resolver.clone();
                let handler = handler.clone();
                workers.spawn(async move {
                    if let Ok(Some(response)) = process_packet(&resolver, &*handler, packet, peer, Transport::Udp).await
                        && let Some(socket) = socket.upgrade()
                    {
                        let _ = udp::send(&socket, &response, peer, source).await;
                    }
                });
            }
        }
    }
    drop(socket);
    while workers.join_next().await.is_some() {}
}

async fn serve_tcp<F, Fut>(
    listener: TcpListener,
    resolver: Arc<Resolver>,
    handler: Handler<F>,
    mut stopped: oneshot::Receiver<()>,
) where
    F: Fn(Msg, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Option<Msg>, Error>> + Send + 'static,
{
    let mut workers = JoinSet::new();
    let (stop, stopping) = watch::channel(false);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            Some(_) = workers.join_next(), if !workers.is_empty() => {},
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { break };
                let resolver = resolver.clone();
                let handler = handler.clone();
                let stopping = stopping.clone();
                workers.spawn(serve_tcp_connection(stream, peer, resolver, handler, stopping));
            }
        }
    }
    drop(listener);
    stop.send_replace(true);
    while workers.join_next().await.is_some() {}
}

async fn serve_tcp_connection<F, Fut>(
    mut stream: TcpStream,
    peer: SocketAddr,
    resolver: Arc<Resolver>,
    handler: Handler<F>,
    mut stopping: watch::Receiver<bool>,
) where
    F: Fn(Msg, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Option<Msg>, Error>> + Send + 'static,
{
    let mut read_timeout = DEFAULT_READ_TIMEOUT;
    loop {
        let request = tokio::select! {
            biased;
            _ = stopping.wait_for(|stopping| *stopping) => return,
            request = timeout(read_timeout, framing::read_tcp_frame(&mut stream)) => match request {
                Ok(Ok(packet)) => packet,
                Ok(Err(_)) | Err(_) => return,
            },
        };
        if request.len() < 17 {
            return;
        }
        match process_packet(&resolver, &*handler, request, peer, Transport::Tcp).await {
            Ok(Some(response))
                if framing::write_tcp_frame(&mut stream, &response)
                    .await
                    .is_ok() => {}
            Ok(None) => {}
            _ => return,
        }
        read_timeout = DEFAULT_TCP_IDLE_TIMEOUT;
    }
}

async fn process_packet<F, Fut>(
    resolver: &Resolver,
    handler: &F,
    packet_bytes: Vec<u8>,
    peer: SocketAddr,
    transport: Transport,
) -> Result<Option<Vec<u8>>, Error>
where
    F: Fn(Msg, SocketAddr) -> Fut,
    Fut: Future<Output = Result<Option<Msg>, Error>>,
{
    if packet_bytes.len() < 8 || packet_bytes[..8] != resolver.certificate.client_magic {
        return plain_handshake(resolver, &packet_bytes)
            .map(Some)
            .ok_or_else(invalid_query);
    }
    let (query_packet, context) = packet::decrypt_query(
        resolver.certificate.construction,
        &resolver.certificate.client_magic,
        &resolver.resolver_secret,
        &packet_bytes,
    )?;
    let query = Msg::unpack(&query_packet)
        .map_err(|e| Error::msg(format!("unpacking dns message: {e}")))?;
    if query.response || query.question.len() != 1 {
        return Err(invalid_query());
    }
    let response = match handler(query.clone(), peer).await {
        Ok(Some(response)) => response,
        Ok(None) => return Ok(None),
        Err(_) => {
            let mut response = Msg::default();
            response.set_rcode(&query, RCODE_SERVER_FAILURE);
            response
        }
    };
    let response = normalize_response(transport, &query, response)?;
    let response = response
        .pack()
        .map_err(|e| Error::msg(format!("packing dns message: {e}")))?;
    packet::encrypt_response(resolver.certificate.construction, context, &response).map(Some)
}

fn invalid_query() -> Error {
    Error::msg("dnscrypt query is invalid and cannot be decrypted")
}

fn plain_handshake(resolver: &Resolver, packet_bytes: &[u8]) -> Option<Vec<u8>> {
    let query = Msg::unpack(packet_bytes).ok()?;
    if query.response || query.question.len() != 1 {
        return None;
    }
    let question = &query.question[0];
    // Go lowercases the queried name but not the configured provider name.
    let provider = resolver.provider.as_bytes();
    let provider = provider.strip_suffix(b".").unwrap_or(provider);
    let name = question.name.to_ascii_lowercase();
    if question.qtype != TYPE_TXT || name.strip_suffix(b".") != Some(provider) {
        return None;
    }
    let mut response = Msg::default();
    response.set_reply(&query);
    response.authoritative = true;
    response.recursion_available = true;
    response.answer.push(Record::new(
        question.name.clone(),
        TYPE_TXT,
        60,
        RData::Txt(vec![pack_txt_string(&resolver.certificate.encode())]),
    ));
    response.pack().ok()
}

fn normalize_response(transport: Transport, query: &Msg, mut response: Msg) -> Result<Msg, Error> {
    let limit = if transport == Transport::Tcp {
        u16::MAX as usize
    } else {
        query
            .edns0()
            .map_or(512, |opt| usize::from(opt.udp_size()).max(512))
    };
    response.truncate(limit.saturating_sub(64));
    if transport == Transport::Udp && response.truncated {
        response.answer.clear();
    }
    Ok(response)
}

pub(crate) fn pack_txt_string(bytes: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(bytes.len());
    for &byte in bytes {
        match byte {
            b'"' | b'\\' => {
                output.push(b'\\');
                output.push(byte);
            }
            0..=0x1f | 0x7f..=u8::MAX => {
                output.extend_from_slice(format!("\\{byte:03}").as_bytes())
            }
            _ => output.push(byte),
        }
    }
    output
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use std::time::Duration;
    use tokio::{
        io::AsyncReadExt,
        net::{TcpStream, UdpSocket},
    };

    fn test_certificate(secret: [u8; 32], construction: crate::Construction) -> Certificate {
        Certificate {
            construction,
            signature: [0; 64],
            resolver_public: PublicKey::from(&StaticSecret::from(secret)).to_bytes(),
            client_magic: *b"test-onl",
            serial: 1,
            not_before: 1,
            not_after: u32::MAX,
        }
    }

    #[test]
    fn provider_names_ignore_case_and_trailing_dot() {
        let cert = Certificate {
            construction: crate::Construction::XSalsa20Poly1305,
            signature: [0; 64],
            resolver_public: [0; 32],
            client_magic: *b"test-onl",
            serial: 1,
            not_before: 1,
            not_after: u32::MAX,
        };
        let resolver = Resolver {
            provider: "2.dnscrypt-cert.example.test".to_owned(),
            certificate: cert,
            resolver_secret: [0; 32],
        };
        let mut query = Msg::default();
        query.set_question(b"2.DNSCRYPT-CERT.EXAMPLE.TEST.".to_vec(), TYPE_TXT);
        assert!(plain_handshake(&resolver, &query.pack().unwrap()).is_some());
        query.question[0].qtype = agh_dnsmsg::TYPE_A;
        assert!(plain_handshake(&resolver, &query.pack().unwrap()).is_none());
    }

    #[test]
    fn txt_string_escaping_roundtrips_all_bytes() {
        let input: Vec<u8> = (0..=u8::MAX).collect();
        let escaped = pack_txt_string(&input);
        assert_eq!(super::super::client::unpack_txt_string(&escaped), input);
    }

    #[test]
    fn txt_string_escaping_matches_334_byte_go_certificate_case() {
        let mut certificate = b"DNSC".to_vec();
        certificate.extend_from_slice(&[0, 1, 0, 0]);
        certificate.extend(std::iter::repeat_n(0x80, 66));
        certificate.extend(std::iter::repeat_n(b'a', 50));
        let escaped = pack_txt_string(&certificate);
        assert_eq!(certificate.len(), 124);
        assert_eq!(escaped.len(), 334);
        assert_eq!(
            super::super::client::unpack_txt_string(&escaped),
            certificate
        );
    }

    #[test]
    fn response_normalization_truncates_large_udp_answers() {
        use std::net::Ipv4Addr;
        let mut query = Msg::default();
        query.set_question(b"many.example.test.".to_vec(), agh_dnsmsg::TYPE_A);
        let mut response = Msg::default();
        response.set_reply(&query);
        response.answer = (1..=48)
            .map(|i| {
                Record::new(
                    query.question[0].name.clone(),
                    agh_dnsmsg::TYPE_A,
                    60,
                    RData::A(Some(Ipv4Addr::new(192, 0, 2, i))),
                )
            })
            .collect();
        let normalized = normalize_response(Transport::Udp, &query, response).unwrap();
        assert!(normalized.truncated);
        assert!(normalized.answer.is_empty());
    }

    #[tokio::test]
    async fn udp_handshake_replies_from_bound_local_address() {
        let secret = [0x31; 32];
        let resolver = Resolver::new(
            "2.dnscrypt-cert.example.test",
            test_certificate(secret, crate::Construction::XSalsa20Poly1305),
            secret,
        )
        .unwrap();
        let server = resolver
            .start(
                "127.0.0.1:0".parse().unwrap(),
                Transport::Udp,
                |_, _| async { Err(Error::msg("unexpected encrypted request")) },
            )
            .await
            .unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut query = Msg::default();
        query.set_question(b"2.dnscrypt-cert.example.test.".to_vec(), TYPE_TXT);
        socket
            .send_to(&query.pack().unwrap(), server.local_addr())
            .await
            .unwrap();
        let mut response = [0; 1536];
        let (size, source) =
            tokio::time::timeout(Duration::from_secs(1), socket.recv_from(&mut response))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(source, server.local_addr());
        let response = Msg::unpack(&response[..size]).unwrap();
        assert_eq!(response.answer.len(), 1);
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn tcp_connection_serves_multiple_encrypted_queries() {
        let resolver_secret = [0x31; 32];
        let construction = crate::Construction::XChaCha20Poly1305;
        let certificate = test_certificate(resolver_secret, construction);
        let resolver_public = certificate.resolver_public;
        let resolver = Resolver::new(
            "2.dnscrypt-cert.example.test",
            certificate.clone(),
            resolver_secret,
        )
        .unwrap();
        let server = resolver
            .start(
                "127.0.0.1:0".parse().unwrap(),
                Transport::Tcp,
                |query, _| async move {
                    let mut response = Msg::default();
                    response.set_reply(&query);
                    Ok(Some(response))
                },
            )
            .await
            .unwrap();
        let client_secret = [0x23; 32];
        let client_public = PublicKey::from(&StaticSecret::from(client_secret)).to_bytes();
        let mut stream = tokio::net::TcpStream::connect(server.local_addr())
            .await
            .unwrap();
        for id in 0..10_u16 {
            let query = Msg {
                id,
                recursion_desired: true,
                question: vec![agh_dnsmsg::Question {
                    name: b"reused.example.test.".to_vec(),
                    qtype: agh_dnsmsg::TYPE_A,
                    qclass: agh_dnsmsg::CLASS_INET,
                }],
                ..Msg::default()
            };
            let (encrypted, context) = crate::packet::encrypt_query(
                construction,
                &certificate.client_magic,
                &client_secret,
                &client_public,
                &resolver_public,
                &query.pack().unwrap(),
            )
            .unwrap();
            framing::write_tcp_frame(&mut stream, &encrypted)
                .await
                .unwrap();
            let encrypted_response = framing::read_tcp_frame(&mut stream).await.unwrap();
            let response = crate::packet::decrypt_response(
                construction,
                &context.shared_key,
                &context.client_nonce,
                &encrypted_response,
            )
            .unwrap();
            assert_eq!(Msg::unpack(&response).unwrap().id, id);
        }
        drop(stream);
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn tcp_stalled_first_frame_uses_two_second_read_deadline() {
        let secret = [0x31; 32];
        let resolver = Resolver::new(
            "2.dnscrypt-cert.example.test",
            test_certificate(secret, crate::Construction::XSalsa20Poly1305),
            secret,
        )
        .unwrap();
        let server = resolver
            .start(
                "127.0.0.1:0".parse().unwrap(),
                Transport::Tcp,
                |_, _| async { Err(Error::msg("unexpected encrypted request")) },
            )
            .await
            .unwrap();
        let mut stream = TcpStream::connect(server.local_addr()).await.unwrap();
        let started = std::time::Instant::now();
        let mut byte = [0; 1];
        let result = tokio::time::timeout(Duration::from_secs(4), stream.read(&mut byte))
            .await
            .expect("server did not close stalled connection");
        assert!(result.is_err() || result.unwrap() == 0);
        assert!(started.elapsed() >= Duration::from_secs(1));
        server.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn tcp_idle_connection_uses_eight_second_deadline_after_first_frame() {
        let secret = [0x31; 32];
        let resolver = Resolver::new(
            "2.dnscrypt-cert.example.test",
            test_certificate(secret, crate::Construction::XSalsa20Poly1305),
            secret,
        )
        .unwrap();
        let server = resolver
            .start(
                "127.0.0.1:0".parse().unwrap(),
                Transport::Tcp,
                |_, _| async { Err(Error::msg("unexpected encrypted request")) },
            )
            .await
            .unwrap();
        let mut stream = TcpStream::connect(server.local_addr()).await.unwrap();
        let mut query = Msg::default();
        query.set_question(b"2.dnscrypt-cert.example.test.".to_vec(), TYPE_TXT);
        framing::write_tcp_frame(&mut stream, &query.pack().unwrap())
            .await
            .unwrap();
        let response = framing::read_tcp_frame(&mut stream).await.unwrap();
        assert!(!response.is_empty());

        let started = std::time::Instant::now();
        let mut byte = [0; 1];
        let result = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut byte))
            .await
            .expect("server did not close idle connection");
        assert!(result.is_err() || result.unwrap() == 0);
        assert!(started.elapsed() >= Duration::from_secs(7));
        server.shutdown().await.unwrap();
    }

    fn answer(response: Msg) -> Option<Msg> {
        Some(response)
    }

    const SLOW: Duration = Duration::from_millis(500);

    async fn slow_server(
        transport: Transport,
        address: &str,
    ) -> (RunningServer, Arc<std::sync::atomic::AtomicBool>) {
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let secret = [0x31; 32];
        let certificate = test_certificate(secret, crate::Construction::XSalsa20Poly1305);
        let flag = done.clone();
        let server = Resolver::new("2.dnscrypt-cert.example.test", certificate, secret)
            .unwrap()
            .start(address.parse().unwrap(), transport, move |query, _| {
                let flag = flag.clone();
                async move {
                    tokio::time::sleep(SLOW).await;
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    let mut response = Msg::default();
                    response.set_reply(&query);
                    Ok(answer(response))
                }
            })
            .await
            .unwrap();
        (server, done)
    }

    fn encrypted_query() -> Vec<u8> {
        let resolver_public = PublicKey::from(&StaticSecret::from([0x31; 32])).to_bytes();
        let client_secret = [0x23; 32];
        let client_public = PublicKey::from(&StaticSecret::from(client_secret)).to_bytes();
        let mut query = Msg::default();
        query.set_question(b"slow.example.test.".to_vec(), agh_dnsmsg::TYPE_A);
        crate::packet::encrypt_query(
            crate::Construction::XSalsa20Poly1305,
            b"test-onl",
            &client_secret,
            &client_public,
            &resolver_public,
            &query.pack().unwrap(),
        )
        .unwrap()
        .0
    }

    #[tokio::test]
    async fn shutdown_lets_an_in_flight_tcp_handler_reply() {
        let (server, _) = slow_server(Transport::Tcp, "127.0.0.1:0").await;
        let mut stream = TcpStream::connect(server.local_addr()).await.unwrap();
        framing::write_tcp_frame(&mut stream, &encrypted_query())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (shutdown, reply) = tokio::join!(
            timeout(Duration::from_secs(3), server.shutdown()),
            framing::read_tcp_frame(&mut stream)
        );
        shutdown.unwrap().unwrap();
        assert!(!reply.unwrap().is_empty());
    }

    #[tokio::test]
    async fn shutdown_closes_idle_tcp_connections_at_once() {
        let (server, _) = slow_server(Transport::Tcp, "127.0.0.1:0").await;
        let _idle = TcpStream::connect(server.local_addr()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        timeout(Duration::from_millis(500), server.shutdown())
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn shutdown_waits_for_udp_handlers_and_frees_the_port() {
        let (server, done) = slow_server(Transport::Udp, "127.0.0.1:0").await;
        let address = server.local_addr();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.send_to(&encrypted_query(), address).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let shutdown = tokio::spawn(server.shutdown());
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Go closes the socket first and then waits for the handlers.
        UdpSocket::bind(address).await.unwrap();
        assert!(!done.load(std::sync::atomic::Ordering::SeqCst));
        shutdown.await.unwrap().unwrap();
        assert!(done.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn handler_without_a_response_sends_nothing_and_keeps_the_connection() {
        let secret = [0x31; 32];
        let certificate = test_certificate(secret, crate::Construction::XSalsa20Poly1305);
        let server = Resolver::new("2.dnscrypt-cert.example.test", certificate, secret)
            .unwrap()
            .start(
                "127.0.0.1:0".parse().unwrap(),
                Transport::Tcp,
                |_, _| async { Ok(None) },
            )
            .await
            .unwrap();
        let mut stream = TcpStream::connect(server.local_addr()).await.unwrap();
        framing::write_tcp_frame(&mut stream, &encrypted_query())
            .await
            .unwrap();
        // The next reply on the connection is the certificate one.
        let mut query = Msg::default();
        query.set_question(b"2.dnscrypt-cert.example.test.".to_vec(), TYPE_TXT);
        query.id = 0x1234;
        framing::write_tcp_frame(&mut stream, &query.pack().unwrap())
            .await
            .unwrap();
        let response = framing::read_tcp_frame(&mut stream).await.unwrap();
        assert_eq!(Msg::unpack(&response).unwrap().id, 0x1234);
        server.shutdown().await.unwrap();
    }

    async fn udp_source(bind: &str) {
        let (server, _) = slow_server(Transport::Udp, bind).await;
        let target = SocketAddr::from(([127, 0, 0, 2], server.local_addr().port()));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut query = Msg::default();
        query.set_question(b"2.dnscrypt-cert.example.test.".to_vec(), TYPE_TXT);
        for packet in [query.pack().unwrap(), encrypted_query()] {
            socket.send_to(&packet, target).await.unwrap();
            let mut buffer = [0; 1536];
            let (_, source) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(source, target, "bound to {bind}");
        }
    }

    #[tokio::test]
    async fn wildcard_udp_replies_from_the_queried_address() {
        udp_source("0.0.0.0:0").await;
        udp_source("[::]:0").await;
    }

    #[test]
    fn provider_name_is_not_lowercased_as_in_go() {
        let secret = [0x31; 32];
        let resolver = Resolver::new(
            "2.DNSCrypt-cert.example.test",
            test_certificate(secret, crate::Construction::XSalsa20Poly1305),
            secret,
        )
        .unwrap();
        let mut query = Msg::default();
        query.set_question(b"2.DNSCrypt-cert.example.test.".to_vec(), TYPE_TXT);
        assert!(plain_handshake(&resolver, &query.pack().unwrap()).is_none());
    }
}
