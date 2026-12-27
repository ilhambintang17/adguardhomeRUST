//! QUIC-based DNS upstream transports.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use agh_dnsmsg::{MAX_MSG_SIZE, Msg};
use bytes::{Buf, Bytes};
use http::{
    HeaderValue, Method, Request as HttpRequest, Uri,
    header::{ACCEPT, AUTHORIZATION},
};
use quinn::{
    ClientConfig as QuinnClientConfig, Endpoint,
    crypto::rustls::QuicClientConfig as QuicTlsClientConfig,
};
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout, timeout_at};

use crate::upstream_tls::{basic_authorization, doh_response, go_io_error, redacted_url};
use crate::{Error, Exchange, Upstream};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const DOQ_ALPN_COMPATIBILITY: &[&[u8]] = &[b"doq", b"doq-i00", b"dq", b"doq-i02"];

/// A connection, whether it was already cached, and its 0-RTT verdict.
type Acquired<C, E> = Result<(C, bool, Option<E>), Error>;

/// The retry loop depends only on connection acquisition, an exchange, and
/// invalidation. Keeping those operations behind this private seam lets unit
/// tests model a server closing a cached connection without binding a socket.
trait DoqRequestOps: Sync {
    type Connection: Send + Sync;
    type EarlyData: Future<Output = bool> + Send + 'static;

    fn get_connection<'a>(
        &'a self,
        allow_0rtt: bool,
    ) -> impl Future<Output = Acquired<Self::Connection, Self::EarlyData>> + Send + 'a;

    fn exchange_connection<'a>(
        &'a self,
        connection: &'a Self::Connection,
        request: &'a Msg,
        wire: &'a [u8],
    ) -> impl Future<Output = Result<Msg, Error>> + Send + 'a;

    fn close_connection(&self, connection: &Self::Connection);

    fn clear_connection<'a>(
        &'a self,
        failed: &'a Self::Connection,
    ) -> impl Future<Output = ()> + Send + 'a;

    fn early_data_result(&self, _accepted: bool) {}
}

/// A DNS-over-QUIC upstream with a reconnectable shared QUIC connection.
pub struct DoqUpstream {
    endpoint: LazyEndpoint,
    target: SocketAddr,
    server_name: String,
    address: String,
    deadline: Duration,
    connection: Mutex<Option<quinn::Connection>>,
    #[cfg(test)]
    early_data_accepted: AtomicBool,
}

impl DoqUpstream {
    /// Creates a DoQ upstream from a resolved address and a TLS client config.
    pub fn new(
        target: SocketAddr,
        server_name: impl Into<String>,
        mut tls: ClientConfig,
        deadline: Duration,
    ) -> Result<Self, Error> {
        let server_name = server_name.into();
        tls.alpn_protocols = doq_alpn_protocols();
        let endpoint = LazyEndpoint::new(target, tls)?;
        Ok(Self {
            endpoint,
            target,
            address: format!(
                "quic://{}",
                crate::upstream_tls::authority(&server_name, target.port())
            ),
            server_name,
            deadline: effective_timeout(deadline),
            connection: Mutex::new(None),
            #[cfg(test)]
            early_data_accepted: AtomicBool::new(false),
        })
    }

    async fn request(&self, request: &Msg) -> Result<Msg, Error> {
        let mut wire = request
            .pack()
            .map_err(|error| Error::new(error.to_string()))?;
        wire[..2].copy_from_slice(&0u16.to_be_bytes());
        doq_request_with_retry(self, request, &wire, self.deadline).await
    }

    async fn connection(
        &self,
        allow_0rtt: bool,
    ) -> Result<(quinn::Connection, bool, Option<quinn::ZeroRttAccepted>), Error> {
        let mut current = self.connection.lock().await;
        if let Some(connection) = current.as_ref() {
            return Ok((connection.clone(), true, None));
        }
        let dialing = |error: &dyn std::fmt::Display| {
            Error::new(format!(
                "dialing quic connection to {}: {error}",
                self.address
            ))
        };
        let connecting = self
            .endpoint
            .get()?
            .connect(self.target, &self.server_name)
            .map_err(|error| dialing(&error))?;
        let connecting = if allow_0rtt {
            connecting.into_0rtt()
        } else {
            Err(connecting)
        };
        let (connection, early_data) = match connecting {
            Ok((connection, accepted)) => (connection, Some(accepted)),
            Err(connecting) => {
                let connection = timeout(self.deadline, connecting)
                    .await
                    .map_err(|_| dialing(&"context deadline exceeded"))?
                    .map_err(|error| dialing(&error))?;
                (connection, None)
            }
        };
        *current = Some(connection.clone());
        Ok((connection, false, early_data))
    }

    async fn clear_connection(&self, failed: &quinn::Connection) {
        let mut current = self.connection.lock().await;
        if current
            .as_ref()
            .is_some_and(|connection| connection.stable_id() == failed.stable_id())
        {
            *current = None;
        }
    }

    async fn exchange_connection(
        &self,
        connection: &quinn::Connection,
        request: &Msg,
        wire: &[u8],
    ) -> Result<Msg, Error> {
        let until = Instant::now() + self.deadline;
        let address = &self.address;
        let opening = |error: &dyn std::fmt::Display| {
            Error::new(format!(
                "opening stream: failed to open a QUIC stream: {error}"
            ))
        };
        let (mut send, mut receive) = timeout_at(until, connection.open_bi())
            .await
            .map_err(|_| opening(&"context deadline exceeded"))?
            .map_err(|error| opening(&error))?;
        let writing = |error: &dyn std::fmt::Display| {
            Error::new(format!("failed to write to a QUIC stream: {error}"))
        };
        timeout_at(until, async {
            send.write_u16(wire.len() as u16).await?;
            send.write_all(wire).await?;
            Ok::<_, std::io::Error>(())
        })
        .await
        .map_err(|_| writing(&"deadline exceeded"))?
        .map_err(|error| writing(&error))?;
        // A failure shows up when reading.
        let _ = send.finish();
        let packet = timeout_at(until, read_quic_frame(&mut receive))
            .await
            .map_err(|_| Error::new(format!("from {address}: deadline exceeded")))?
            .map_err(|error| Error::new(format!("from {address}: {error}")))?;
        // Go checks neither the ID nor the question of a DoQ answer.
        let mut response = Msg::unpack(&packet).map_err(|error| {
            Error::new(format!(
                "from {address}: from {address}: unpacking response: {error}"
            ))
        })?;
        response.id = request.id;
        Ok(response)
    }
}

async fn doq_request_with_retry<O: DoqRequestOps>(
    ops: &O,
    request: &Msg,
    wire: &[u8],
    deadline: Duration,
) -> Result<Msg, Error> {
    let mut allow_0rtt = true;
    for attempt in 0..=2 {
        let step = if attempt == 0 {
            "getting conn"
        } else {
            "getting new conn"
        };
        let (connection, cached, early_data) = ops
            .get_connection(allow_0rtt)
            .await
            .map_err(|error| Error::new(format!("{step}: {error}")))?;
        let used_early_data = early_data.is_some();
        let result = ops.exchange_connection(&connection, request, wire).await;
        let early_rejected = if let Some(accepted) = early_data {
            let accepted = timeout(deadline, accepted)
                .await
                .map_err(|_| Error::new("exchanging over quic: i/o timeout"))?;
            ops.early_data_result(accepted);
            !accepted
        } else {
            false
        };
        let should_retry = early_rejected || ((cached || used_early_data) && result.is_err());
        if !should_retry || attempt == 2 {
            return result;
        }
        ops.close_connection(&connection);
        ops.clear_connection(&connection).await;
        allow_0rtt = !used_early_data && !early_rejected;
    }
    Err(Error::new("failed to reconnect over quic"))
}

async fn read_quic_frame(reader: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, Error> {
    let size = usize::from(reader.read_u16().await.map_err(|error| {
        Error::new(format!("reading response length: {}", go_io_error(&error)))
    })?);
    if size == 0 {
        return Err(Error::new("response length: not positive: 0"));
    }
    let mut packet = vec![0; size];
    reader.read_exact(&mut packet).await.map_err(|error| {
        Error::new(match error.kind() {
            std::io::ErrorKind::UnexpectedEof => "unexpected EOF".to_owned(),
            _ => error.to_string(),
        })
    })?;
    Ok(packet)
}

impl Upstream for DoqUpstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(self.request(request))
    }
}

impl DoqRequestOps for DoqUpstream {
    type Connection = quinn::Connection;
    type EarlyData = quinn::ZeroRttAccepted;

    async fn get_connection(
        &self,
        allow_0rtt: bool,
    ) -> Acquired<Self::Connection, Self::EarlyData> {
        DoqUpstream::connection(self, allow_0rtt).await
    }

    fn exchange_connection<'a>(
        &'a self,
        connection: &'a Self::Connection,
        request: &'a Msg,
        wire: &'a [u8],
    ) -> impl Future<Output = Result<Msg, Error>> + Send + 'a {
        DoqUpstream::exchange_connection(self, connection, request, wire)
    }

    fn close_connection(&self, connection: &Self::Connection) {
        connection.close(0u32.into(), b"retrying failed cached connection");
    }

    fn clear_connection<'a>(
        &'a self,
        failed: &'a Self::Connection,
    ) -> impl Future<Output = ()> + Send + 'a {
        DoqUpstream::clear_connection(self, failed)
    }

    fn early_data_result(&self, accepted: bool) {
        #[cfg(test)]
        self.early_data_accepted.store(accepted, Ordering::Relaxed);
        #[cfg(not(test))]
        let _ = accepted;
    }
}

/// A DNS-over-HTTP/3 upstream.
pub struct Doh3Upstream {
    endpoint: LazyEndpoint,
    target: SocketAddr,
    server_name: String,
    uri: Uri,
    address: String,
    deadline: Duration,
    client: Mutex<Option<H3Client>>,
    authorization: Option<HeaderValue>,
    #[cfg(test)]
    early_data_accepted: AtomicBool,
}

type H3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct H3Client {
    connection: quinn::Connection,
    sender: H3Sender,
    _driver: AbortOnDrop,
}

impl Doh3Upstream {
    /// Creates an HTTP/3 upstream using the supplied DNS path and TLS config.
    pub fn new(
        target: SocketAddr,
        server_name: impl Into<String>,
        path: &str,
        mut tls: ClientConfig,
        deadline: Duration,
    ) -> Result<Self, Error> {
        let server_name = server_name.into();
        let path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        let uri = format!(
            "https://{}{}",
            crate::upstream_tls::authority(&server_name, target.port()),
            path
        )
        .parse()
        .map_err(|error| Error::new(format!("parsing doh uri: {error}")))?;
        let address = format!(
            "https://{}{}",
            crate::upstream_tls::authority(&server_name, target.port()),
            path
        );
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let endpoint = LazyEndpoint::new(target, tls)?;
        Ok(Self {
            endpoint,
            target,
            server_name,
            uri,
            address,
            deadline: effective_timeout(deadline),
            client: Mutex::new(None),
            authorization: None,
            #[cfg(test)]
            early_data_accepted: AtomicBool::new(false),
        })
    }

    /// Sends `userinfo` (`user[:password]`) as Basic authentication.
    pub(crate) fn with_userinfo(mut self, userinfo: &str) -> Self {
        self.authorization = basic_authorization(userinfo);
        let host = self
            .uri
            .authority()
            .map_or("", |authority| authority.as_str());
        self.address = redacted_url(userinfo, host, self.uri.path());
        self
    }

    /// Whether a QUIC connection can be set up, without keeping it.
    pub(crate) async fn probe(&self) -> Result<(), Error> {
        let connecting = self
            .endpoint
            .get()?
            .connect(self.target, &self.server_name)
            .map_err(|error| Error::new(error.to_string()))?;
        let connection = timeout(self.deadline, connecting)
            .await
            .map_err(|_| Error::new("i/o timeout"))?
            .map_err(|error| Error::new(error.to_string()))?;
        connection.close(0u32.into(), b"");
        Ok(())
    }

    fn requesting(&self, error: impl std::fmt::Display) -> Error {
        Error::new(format!("exchanging: requesting {}: {error}", self.address))
    }

    async fn request(&self, request: &Msg) -> Result<Msg, Error> {
        let mut wire = request
            .pack()
            .map_err(|error| Error::new(error.to_string()))?;
        wire[..2].copy_from_slice(&0u16.to_be_bytes());
        let encoded = encode_base64url(&wire);
        let separator = if self.uri.query().is_some() { "&" } else { "?" };
        let uri: Uri = format!("{}{separator}dns={encoded}", self.uri)
            .parse()
            .map_err(|error| Error::new(format!("parsing doh query uri: {error}")))?;
        let mut allow_0rtt = true;
        for attempt in 0..=2 {
            let (connection, sender, cached, early_data) = self.client(allow_0rtt).await?;
            let used_early_data = early_data.is_some();
            let attempted = timeout(self.deadline, self.exchange_h3(&sender, &uri, request)).await;
            let timed_out = attempted.is_err();
            let result = attempted.unwrap_or_else(|_| Err(self.requesting("i/o timeout")));
            let early_rejected = if let Some(accepted) = early_data {
                let accepted = timeout(self.deadline, accepted).await.unwrap_or(false);
                #[cfg(test)]
                self.early_data_accepted.store(accepted, Ordering::Relaxed);
                !accepted
            } else {
                false
            };
            // Go retries a cached client after a timeout or a lost connection.
            let lost = timed_out || connection.close_reason().is_some();
            let should_retry =
                early_rejected || ((cached || used_early_data) && result.is_err() && lost);
            if !should_retry || attempt == 2 {
                // And drops the client after any failure.
                if result.is_err() {
                    connection.close(0u32.into(), b"");
                    self.clear_client(&connection).await;
                }
                return result;
            }
            connection.close(0u32.into(), b"retrying failed cached connection");
            self.clear_client(&connection).await;
            allow_0rtt = !used_early_data && !early_rejected;
        }
        Err(Error::new("failed to reconnect over h3"))
    }

    async fn client(
        &self,
        allow_0rtt: bool,
    ) -> Result<
        (
            quinn::Connection,
            H3Sender,
            bool,
            Option<quinn::ZeroRttAccepted>,
        ),
        Error,
    > {
        let mut current = self.client.lock().await;
        if let Some(client) = current.as_ref() {
            return Ok((client.connection.clone(), client.sender.clone(), true, None));
        }
        let building = async {
            let connecting = self
                .endpoint
                .get()?
                .connect(self.target, &self.server_name)
                .map_err(|error| Error::new(error.to_string()))?;
            let connecting = if allow_0rtt {
                connecting.into_0rtt()
            } else {
                Err(connecting)
            };
            let (connection, early_data) = match connecting {
                Ok((connection, accepted)) => (connection, Some(accepted)),
                Err(connecting) => {
                    let connection = connecting
                        .await
                        .map_err(|error| Error::new(error.to_string()))?;
                    (connection, None)
                }
            };
            let (driver, sender) = h3::client::builder()
                .build(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(|error| Error::new(format!("starting h3 connection: {error}")))?;
            Ok::<_, Error>((connection, early_data, driver, sender))
        };
        // The lock is held, so this must not wait forever.
        let (connection, early_data, mut driver, sender) = timeout(self.deadline, building)
            .await
            .map_err(|_| self.requesting("i/o timeout"))?
            .map_err(|error| self.requesting(error))?;
        let driver_task = tokio::spawn(async move { driver.wait_idle().await });
        *current = Some(H3Client {
            connection: connection.clone(),
            sender: sender.clone(),
            _driver: AbortOnDrop(driver_task.abort_handle()),
        });
        Ok((connection, sender, false, early_data))
    }

    async fn exchange_h3(&self, sender: &H3Sender, uri: &Uri, request: &Msg) -> Result<Msg, Error> {
        let mut sender = sender.clone();
        let mut builder = HttpRequest::builder()
            .method(Method::GET)
            .uri(uri.clone())
            .header(ACCEPT, "application/dns-message");
        if let Some(value) = &self.authorization {
            builder = builder.header(AUTHORIZATION, value);
        }
        let http_request = builder
            .body(())
            .map_err(|error| Error::new(format!("building doh request: {error}")))?;
        let mut stream = sender
            .send_request(http_request)
            .await
            .map_err(|error| self.requesting(error))?;
        stream
            .finish()
            .await
            .map_err(|error| self.requesting(error))?;
        let response = stream
            .recv_response()
            .await
            .map_err(|error| self.requesting(error))?;
        let reading = |error: &dyn std::fmt::Display| {
            Error::new(format!("exchanging: reading {}: {error}", self.address))
        };
        let mut packet = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.map_err(|error| reading(&error))? {
            let size = chunk.remaining();
            if size > MAX_MSG_SIZE.saturating_sub(packet.len()) {
                return Err(reading(&"response overflows DNS message buffer"));
            }
            packet.extend_from_slice(&chunk.copy_to_bytes(size));
        }
        doh_response(request, &self.address, response.status(), &packet)
    }

    async fn clear_client(&self, failed: &quinn::Connection) {
        let mut current = self.client.lock().await;
        if current
            .as_ref()
            .is_some_and(|client| client.connection.stable_id() == failed.stable_id())
        {
            *current = None;
        }
    }
}

impl Upstream for Doh3Upstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(self.request(request))
    }
}

/// A client endpoint whose socket is bound on the first connection, as Go
/// dials no earlier than the first exchange.
struct LazyEndpoint {
    local: SocketAddr,
    config: QuinnClientConfig,
    endpoint: OnceLock<Endpoint>,
}

impl LazyEndpoint {
    fn new(target: SocketAddr, mut tls: ClientConfig) -> Result<Self, Error> {
        // DNS questions are idempotent, so QUIC early data can be replayed
        // safely.
        tls.enable_early_data = true;
        let local_ip = match target.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let crypto = QuicTlsClientConfig::try_from(tls)
            .map_err(|error| Error::new(format!("configuring quic TLS: {error}")))?;
        Ok(Self {
            local: SocketAddr::new(local_ip, 0),
            config: QuinnClientConfig::new(Arc::new(crypto)),
            endpoint: OnceLock::new(),
        })
    }

    /// Must run inside a tokio runtime.
    fn get(&self) -> Result<&Endpoint, Error> {
        if let Some(endpoint) = self.endpoint.get() {
            return Ok(endpoint);
        }
        let mut endpoint = Endpoint::client(self.local)
            .map_err(|error| Error::new(format!("binding quic client: {error}")))?;
        endpoint.set_default_client_config(self.config.clone());
        Ok(self.endpoint.get_or_init(|| endpoint))
    }
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn effective_timeout(deadline: Duration) -> Duration {
    if deadline.is_zero() {
        DEFAULT_TIMEOUT
    } else {
        deadline
    }
}

fn doq_alpn_protocols() -> Vec<Vec<u8>> {
    DOQ_ALPN_COMPATIBILITY
        .iter()
        .map(|protocol| protocol.to_vec())
        .collect()
}

pub(crate) fn encode_base64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied();
        let third = chunk.get(2).copied();
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from(((first & 0x03) << 4) | second.map_or(0, |value| value >> 4))],
        ));
        if let Some(second) = second {
            output.push(char::from(
                TABLE[usize::from(((second & 0x0f) << 2) | third.map_or(0, |value| value >> 6))],
            ));
        }
        if let Some(third) = third {
            output.push(char::from(TABLE[usize::from(third & 0x3f)]));
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use crate::upstream_quic::Acquired;
    use std::{
        path::Path,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use agh_dnsmsg::{Msg, TYPE_A};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use tokio::io::AsyncWriteExt;
    use tokio::sync::{Barrier, Mutex};

    use crate::{Config, Error, Exchange, ListenerConfig, Proxy, Upstream};

    use super::{
        DOQ_ALPN_COMPATIBILITY, Doh3Upstream, DoqRequestOps, DoqUpstream, doq_alpn_protocols,
        doq_request_with_retry, read_quic_frame,
    };

    #[test]
    fn doq_upstream_advertises_go_compatibility_alpn_protocols() {
        let expected = DOQ_ALPN_COMPATIBILITY
            .iter()
            .map(|protocol| protocol.to_vec())
            .collect::<Vec<_>>();
        assert_eq!(doq_alpn_protocols(), expected);
    }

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

    struct FakeDoqSession {
        generation: usize,
        server_closed: Arc<AtomicBool>,
        stale_exchange_barrier: Arc<Barrier>,
        stale_exchange_count: Arc<AtomicUsize>,
    }

    impl FakeDoqSession {
        async fn exchange(&self, request: &Msg) -> Result<Msg, Error> {
            if self.generation == 1 && self.server_closed.load(Ordering::Acquire) {
                self.stale_exchange_count.fetch_add(1, Ordering::Relaxed);
                self.stale_exchange_barrier.wait().await;
                return Err(Error::new("server closed cached QUIC connection"));
            }

            let mut response = Msg::default();
            response.set_reply(request);
            Ok(response)
        }
    }

    struct FakeDoqRequestOps {
        current: Mutex<Option<Arc<FakeDoqSession>>>,
        connection_count: AtomicUsize,
        server_closed: Arc<AtomicBool>,
        stale_exchange_barrier: Arc<Barrier>,
        stale_exchange_count: Arc<AtomicUsize>,
    }

    impl FakeDoqRequestOps {
        fn new(concurrent_stale_exchanges: usize) -> Self {
            Self {
                current: Mutex::new(None),
                connection_count: AtomicUsize::new(0),
                server_closed: Arc::new(AtomicBool::new(false)),
                stale_exchange_barrier: Arc::new(Barrier::new(concurrent_stale_exchanges)),
                stale_exchange_count: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl DoqRequestOps for FakeDoqRequestOps {
        type Connection = Arc<FakeDoqSession>;
        type EarlyData = std::future::Ready<bool>;

        async fn get_connection(
            &self,
            _allow_0rtt: bool,
        ) -> Acquired<Self::Connection, Self::EarlyData> {
            let mut current = self.current.lock().await;
            if let Some(connection) = current.as_ref() {
                return Ok((Arc::clone(connection), true, None));
            }

            let generation = self.connection_count.fetch_add(1, Ordering::Relaxed) + 1;
            let connection = Arc::new(FakeDoqSession {
                generation,
                server_closed: Arc::clone(&self.server_closed),
                stale_exchange_barrier: Arc::clone(&self.stale_exchange_barrier),
                stale_exchange_count: Arc::clone(&self.stale_exchange_count),
            });
            *current = Some(Arc::clone(&connection));
            Ok((connection, false, None))
        }

        fn exchange_connection<'a>(
            &'a self,
            connection: &'a Self::Connection,
            request: &'a Msg,
            _wire: &'a [u8],
        ) -> impl Future<Output = Result<Msg, Error>> + Send + 'a {
            connection.exchange(request)
        }

        fn close_connection(&self, _connection: &Self::Connection) {}

        async fn clear_connection<'a>(&'a self, failed: &'a Self::Connection) {
            let mut current = self.current.lock().await;
            if current
                .as_ref()
                .is_some_and(|connection| connection.generation == failed.generation)
            {
                *current = None;
            }
        }
    }

    fn server_tls() -> Result<rustls::ServerConfig, Box<dyn std::error::Error>> {
        let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata");
        let certificates = CertificateDer::pem_file_iter(testdata.join("transport-leaf-cert.pem"))?
            .collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(testdata.join("transport-leaf-key.pem"))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Ok(rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certificates, key)?)
    }

    fn client_tls() -> Result<rustls::ClientConfig, Box<dyn std::error::Error>> {
        let inputs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../app-inputs");
        let certificate = CertificateDer::pem_file_iter(inputs.join("cert.pem"))?
            .next()
            .ok_or("test CA certificate is missing")??;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Ok(rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth())
    }

    // No runtime here, so binding a socket in a constructor would fail.
    #[test]
    fn quic_constructors_do_not_bind() -> Result<(), Box<dyn std::error::Error>> {
        let target = "127.0.0.1:53053".parse()?;
        DoqUpstream::new(target, "dns.example.com", client_tls()?, Duration::ZERO)?;
        Doh3Upstream::new(
            target,
            "dns.example.com",
            "/dns-query",
            client_tls()?,
            Duration::ZERO,
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn quic_frame_reader_handles_one_byte_reads() {
        let payload = vec![0x5a; 127];
        let mut frame = (payload.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        let (mut writer, mut reader) = tokio::io::duplex(1);
        let write = tokio::spawn(async move {
            for byte in frame {
                if writer.write_all(&[byte]).await.is_err() {
                    return false;
                }
            }
            true
        });
        let result = read_quic_frame(&mut reader).await;
        assert_eq!(result.as_deref(), Ok(payload.as_slice()));
        assert!(matches!(write.await, Ok(true)));
    }

    #[tokio::test]
    async fn doq_server_close_recovers_ten_concurrent_exchanges_without_sockets()
    -> Result<(), Box<dyn std::error::Error>> {
        const PARALLEL_EXCHANGES: usize = 10;
        let ops = Arc::new(FakeDoqRequestOps::new(PARALLEL_EXCHANGES));

        let mut warmup = Msg::default();
        warmup.set_question(b"warmup.example.test.".to_vec(), TYPE_A);
        warmup.id = 0x5300;
        let mut warmup_wire = warmup.pack()?;
        warmup_wire[..2].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            doq_request_with_retry(ops.as_ref(), &warmup, &warmup_wire, Duration::from_secs(1))
                .await?
                .id,
            warmup.id
        );
        assert_eq!(ops.connection_count.load(Ordering::Relaxed), 1);

        // Match Go's sequence: establish a cached connection, close it from
        // the server side, then start ten exchanges against that stale handle.
        ops.server_closed.store(true, Ordering::Release);
        let mut tasks = Vec::with_capacity(PARALLEL_EXCHANGES);
        for index in 0..PARALLEL_EXCHANGES {
            let ops = Arc::clone(&ops);
            let mut request = Msg::default();
            request.set_question(b"parallel.example.test.".to_vec(), TYPE_A);
            request.id = 0x5400 + index as u16;
            tasks.push(tokio::spawn(async move {
                let mut wire = request
                    .pack()
                    .map_err(|error| Error::new(error.to_string()))?;
                wire[..2].copy_from_slice(&0u16.to_be_bytes());
                doq_request_with_retry(ops.as_ref(), &request, &wire, Duration::from_secs(1)).await
            }));
        }

        for (index, task) in tasks.into_iter().enumerate() {
            let response = task.await??;
            assert_eq!(response.id, 0x5400 + index as u16);
        }
        assert_eq!(
            ops.stale_exchange_count.load(Ordering::Relaxed),
            PARALLEL_EXCHANGES
        );
        assert_eq!(ops.connection_count.load(Ordering::Relaxed), 2);

        Ok(())
    }

    #[tokio::test]
    async fn quic_upstreams_accept_resumed_0rtt() -> Result<(), Box<dyn std::error::Error>> {
        let proxy = Arc::new(Proxy::new(Config {
            upstreams: vec![Arc::new(Echo)],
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
            client_tls()?,
            Duration::from_secs(2),
        )?;
        let doh3 = Doh3Upstream::new(
            listeners.https3[0],
            "dns.example.com",
            "/dns-query",
            client_tls()?,
            Duration::from_secs(2),
        )?;
        let mut request = Msg::default();
        request.set_question(b"early.example.test.".to_vec(), TYPE_A);
        request.id = 0x7d01;
        assert_eq!(doq.exchange(&request).await?.id, request.id);
        assert_eq!(doh3.exchange(&request).await?.id, request.id);

        let doq_connection_id = doq
            .connection
            .lock()
            .await
            .as_ref()
            .ok_or("DoQ connection missing after first exchange")?
            .stable_id();
        let doh3_connection_id = doh3
            .client
            .lock()
            .await
            .as_ref()
            .ok_or("DoH3 connection missing after first exchange")?
            .connection
            .stable_id();
        assert_eq!(doq.exchange(&request).await?.id, request.id);
        assert_eq!(doh3.exchange(&request).await?.id, request.id);
        assert_eq!(
            doq.connection
                .lock()
                .await
                .as_ref()
                .ok_or("DoQ connection missing after second exchange")?
                .stable_id(),
            doq_connection_id,
            "DoQ should reuse its QUIC connection"
        );
        assert_eq!(
            doh3.client
                .lock()
                .await
                .as_ref()
                .ok_or("DoH3 connection missing after second exchange")?
                .connection
                .stable_id(),
            doh3_connection_id,
            "DoH3 should reuse its QUIC connection"
        );

        // Allow the server's TLS resumption tickets to reach the clients.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let doq_connection = doq
            .connection
            .lock()
            .await
            .take()
            .ok_or("DoQ connection missing after first exchange")?;
        doq_connection.close(0u32.into(), b"test resumption");
        let doh3_client = doh3
            .client
            .lock()
            .await
            .take()
            .ok_or("DoH3 client missing after first exchange")?;
        doh3_client
            .connection
            .close(0u32.into(), b"test resumption");

        assert_eq!(doq.exchange(&request).await?.id, request.id);
        assert_eq!(doh3.exchange(&request).await?.id, request.id);
        assert!(doq.early_data_accepted.load(Ordering::Relaxed));
        assert!(doh3.early_data_accepted.load(Ordering::Relaxed));
        listeners.shutdown().await;
        Ok(())
    }
}
