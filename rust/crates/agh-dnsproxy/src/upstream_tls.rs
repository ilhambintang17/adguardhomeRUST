//! TLS and HTTPS DNS upstream transports.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use agh_dnsmsg::{MAX_MSG_SIZE, Msg};
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, HOST, HeaderValue};
use http::{Method, Request as HttpRequest, Response as HttpResponse, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::upstream::{read_frame, validate_question, write_frame};
use crate::upstream_config::BootstrapResolver;
use crate::upstream_quic::encode_base64url;
use crate::{Error, Exchange, Upstream};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const DOT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_MESSAGE: &str = "application/dns-message";

type DotDialFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn DotConnection>, Error>> + Send + 'a>>;

trait DotConnection: Send {
    fn exchange<'a>(&'a mut self, request: &'a Msg) -> Exchange<'a>;
}

trait DotDialer: Send + Sync {
    fn dial<'a>(
        &'a self,
        target: SocketAddr,
        server_name: &'a str,
        tls: Arc<ClientConfig>,
        tcp_timeout: Duration,
        tls_timeout: Duration,
    ) -> DotDialFuture<'a>;
}

struct TlsDotDialer;

impl DotDialer for TlsDotDialer {
    fn dial<'a>(
        &'a self,
        target: SocketAddr,
        server_name: &'a str,
        tls: Arc<ClientConfig>,
        tcp_timeout: Duration,
        tls_timeout: Duration,
    ) -> DotDialFuture<'a> {
        Box::pin(async move {
            let stream = connect_dot(target, server_name, &tls, tcp_timeout, tls_timeout).await?;
            Ok(Box::new(TlsDotConnection { stream }) as Box<dyn DotConnection>)
        })
    }
}

struct TlsDotConnection {
    stream: TlsStream<TcpStream>,
}

impl DotConnection for TlsDotConnection {
    fn exchange<'a>(&'a mut self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(async move {
            let wire = request
                .pack()
                .map_err(|error| Error::new(error.to_string()))?;
            write_frame(&mut self.stream, &wire)
                .await
                .map_err(|error| Error::new(format!("sending request: {}", go_io_error(&error))))?;
            let mut packet = Vec::new();
            read_frame(&mut self.stream, &mut packet)
                .await
                .map_err(|error| {
                    Error::new(format!("reading response: {}", go_io_error(&error)))
                })?;
            let response = Msg::unpack(&packet)
                .map_err(|error| Error::new(format!("reading response: {error}")))?;
            // Go checks the ID only.
            if response.id != request.id {
                return Err(Error::new("dns: id mismatch"));
            }
            Ok(response)
        })
    }
}

struct DotBootstrap {
    host: String,
    port: u16,
    resolver: Arc<dyn BootstrapResolver>,
}

/// A DNS-over-TLS upstream.
pub struct DotUpstream {
    target: Option<SocketAddr>,
    bootstrap: Option<DotBootstrap>,
    server_name: String,
    address: String,
    tls: Arc<ClientConfig>,
    deadline: Duration,
    dial_timeout: Duration,
    dialer: Arc<dyn DotDialer>,
    /// Idle connections, the most recently used last.
    idle: Mutex<Vec<Box<dyn DotConnection>>>,
}

impl DotUpstream {
    /// Creates a DNS-over-TLS upstream for a resolved server address.
    pub fn new(
        target: SocketAddr,
        server_name: impl Into<String>,
        mut tls: ClientConfig,
        deadline: Duration,
    ) -> Self {
        tls.alpn_protocols = vec![b"dot".to_vec()];
        let server_name = server_name.into();
        Self {
            target: Some(target),
            bootstrap: None,
            address: format!("tls://{}", authority(&server_name, target.port())),
            server_name,
            tls: Arc::new(tls),
            deadline: effective_timeout(deadline),
            dial_timeout: DOT_DIAL_TIMEOUT,
            dialer: Arc::new(TlsDotDialer),
            idle: Mutex::default(),
        }
    }

    pub(crate) fn with_bootstrap(
        host: impl Into<String>,
        port: u16,
        tls: ClientConfig,
        deadline: Duration,
        resolver: Arc<dyn BootstrapResolver>,
    ) -> Self {
        Self::with_bootstrap_and_dialer(
            host,
            port,
            tls,
            deadline,
            DOT_DIAL_TIMEOUT,
            resolver,
            Arc::new(TlsDotDialer),
        )
    }

    fn with_bootstrap_and_dialer(
        host: impl Into<String>,
        port: u16,
        mut tls: ClientConfig,
        deadline: Duration,
        dial_timeout: Duration,
        resolver: Arc<dyn BootstrapResolver>,
        dialer: Arc<dyn DotDialer>,
    ) -> Self {
        tls.alpn_protocols = vec![b"dot".to_vec()];
        let server_name = host.into();
        Self {
            target: None,
            bootstrap: Some(DotBootstrap {
                host: server_name.clone(),
                port,
                resolver,
            }),
            address: format!("tls://{}", authority(&server_name, port)),
            server_name,
            tls: Arc::new(tls),
            deadline: effective_timeout(deadline),
            dial_timeout,
            dialer,
            idle: Mutex::default(),
        }
    }

    async fn request(&self, request: &Msg) -> Result<Msg, Error> {
        // Go obtains a fresh bootstrap dial handler before checking its pool.
        // Keep that ordering while preserving this upstream's idle sockets.
        let targets = self
            .resolve_targets()
            .await
            .map_err(|error| Error::new(format!("getting conn to {}: {error}", self.address)))?;
        let pooled = lock(&self.idle).pop();
        let mut connection = match pooled {
            Some(connection) => connection,
            None => self.connect_to(&targets, "getting conn to").await?,
        };
        if let Ok(response) = self.exchange_on(&mut *connection, request).await {
            lock(&self.idle).push(connection);
            return Ok(response);
        }
        // As Go, one more try on a new connection, pooled or not.
        let mut connection = self.connect_to(&targets, "dialing").await?;
        let response = self.exchange_on(&mut *connection, request).await?;
        lock(&self.idle).push(connection);
        Ok(response)
    }

    async fn connect_to(
        &self,
        targets: &[SocketAddr],
        action: &str,
    ) -> Result<Box<dyn DotConnection>, Error> {
        self.dial(targets).await.map_err(|error| {
            Error::new(format!(
                "{action} {}: connecting to {}: {error}",
                self.address, self.server_name
            ))
        })
    }

    async fn exchange_on(
        &self,
        connection: &mut dyn DotConnection,
        request: &Msg,
    ) -> Result<Msg, Error> {
        match timeout(self.deadline, connection.exchange(request)).await {
            Ok(result) => result.map_err(|error| {
                let text = error.to_string();
                if let Some(cause) = text.strip_prefix("sending request: ") {
                    Error::new(format!("sending request to {}: {cause}", self.address))
                } else if let Some(cause) = text.strip_prefix("reading response: ") {
                    Error::new(format!("reading response from {}: {cause}", self.address))
                } else {
                    error
                }
            }),
            Err(_) => Err(Error::new(format!(
                "reading response from {}: i/o timeout",
                self.address
            ))),
        }
    }

    async fn resolve_targets(&self) -> Result<Vec<SocketAddr>, Error> {
        if let Some(bootstrap) = &self.bootstrap {
            let authority = authority(&bootstrap.host, bootstrap.port);
            let addresses =
                match timeout(self.deadline, bootstrap.resolver.resolve(&bootstrap.host)).await {
                    Ok(Ok(addresses)) => addresses,
                    Ok(Err(error)) => {
                        return Err(Error::new(format!(
                            "dialing {authority:?}: resolving hostname: {error}"
                        )));
                    }
                    Err(_) => {
                        return Err(Error::new(format!(
                            "dialing {authority:?}: resolving hostname: context deadline exceeded"
                        )));
                    }
                };
            Ok(addresses
                .into_iter()
                .map(|address| SocketAddr::new(address, bootstrap.port))
                .collect())
        } else {
            Ok(self.target.into_iter().collect())
        }
    }

    async fn dial(&self, targets: &[SocketAddr]) -> Result<Box<dyn DotConnection>, Error> {
        let mut errors = Vec::with_capacity(targets.len());
        for &target in targets {
            match self
                .dialer
                .dial(
                    target,
                    &self.server_name,
                    self.tls.clone(),
                    self.deadline,
                    self.dial_timeout,
                )
                .await
            {
                Ok(connection) => return Ok(connection),
                Err(error) => errors.push(error.to_string()),
            }
        }
        if errors.is_empty() {
            Err(Error::new("no addresses"))
        } else {
            Err(Error::new(errors.join("\n")))
        }
    }
}

#[cfg(test)]
mod dot_bootstrap_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::time::sleep;

    struct DelayedResolver {
        calls: AtomicUsize,
        deadline: Duration,
    }

    impl crate::upstream_config::BootstrapResolver for DelayedResolver {
        fn resolve<'a>(&'a self, _host: &'a str) -> crate::upstream_config::BootstrapFuture<'a> {
            let call = self.calls.fetch_add(1, Ordering::Relaxed);
            let (delay, last_octet) = match call {
                1 => (self.deadline / 4, 2),
                2 => (self.deadline * 4, 3),
                3 => (self.deadline / 2, 4),
                _ => (Duration::ZERO, 1),
            };
            Box::pin(async move {
                sleep(delay).await;
                Ok(vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, last_octet))])
            })
        }
    }

    struct FakeConnection {
        exchanges: Arc<AtomicUsize>,
        delay: Duration,
    }

    impl DotConnection for FakeConnection {
        fn exchange<'a>(&'a mut self, request: &'a Msg) -> Exchange<'a> {
            let exchange = self.exchanges.fetch_add(1, Ordering::Relaxed);
            let delay = self.delay;
            Box::pin(async move {
                sleep(delay).await;
                if exchange == 2 {
                    Err(Error::new("stale pooled connection"))
                } else {
                    Ok(request.clone())
                }
            })
        }
    }

    struct FakeDialer {
        dials: AtomicUsize,
        exchanges: Arc<AtomicUsize>,
        targets: Mutex<Vec<SocketAddr>>,
        timeouts: Mutex<Vec<(Duration, Duration)>>,
        delay: Duration,
        connection_delay: Duration,
        failures: Vec<String>,
    }

    impl DotDialer for FakeDialer {
        fn dial<'a>(
            &'a self,
            target: SocketAddr,
            _server_name: &'a str,
            _tls: Arc<ClientConfig>,
            tcp_timeout: Duration,
            tls_timeout: Duration,
        ) -> DotDialFuture<'a> {
            let dial_index = self.dials.fetch_add(1, Ordering::Relaxed);
            lock(&self.targets).push(target);
            lock(&self.timeouts).push((tcp_timeout, tls_timeout));
            let delay = self.delay;
            let connection_delay = self.connection_delay;
            if let Some(error) = self.failures.get(dial_index).cloned() {
                return Box::pin(async move { Err(Error::new(error)) });
            }
            let exchanges = self.exchanges.clone();
            Box::pin(async move {
                timeout(tls_timeout, sleep(delay))
                    .await
                    .map_err(|_| Error::new("i/o timeout"))?;
                Ok(Box::new(FakeConnection {
                    exchanges,
                    delay: connection_delay,
                }) as Box<dyn DotConnection>)
            })
        }
    }

    struct FixedResolver {
        calls: AtomicUsize,
        result: Result<Vec<IpAddr>, String>,
    }

    impl crate::upstream_config::BootstrapResolver for FixedResolver {
        fn resolve<'a>(&'a self, _host: &'a str) -> crate::upstream_config::BootstrapFuture<'a> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let result = self.result.clone();
            Box::pin(async move { result.map_err(Error::new) })
        }
    }

    fn fake_dialer(
        delay: Duration,
        connection_delay: Duration,
        failures: Vec<String>,
    ) -> Arc<FakeDialer> {
        Arc::new(FakeDialer {
            dials: AtomicUsize::new(0),
            exchanges: Arc::new(AtomicUsize::new(0)),
            targets: Mutex::default(),
            delay,
            connection_delay,
            failures,
            timeouts: Mutex::default(),
        })
    }

    fn fixed_resolver(result: Result<Vec<IpAddr>, String>) -> Arc<FixedResolver> {
        Arc::new(FixedResolver {
            calls: AtomicUsize::new(0),
            result,
        })
    }

    fn upstream_with_fake(
        deadline: Duration,
        resolver: Arc<dyn crate::upstream_config::BootstrapResolver>,
        dialer: Arc<dyn DotDialer>,
    ) -> DotUpstream {
        DotUpstream::with_bootstrap_and_dialer(
            "bootstrap.test",
            853,
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("supported TLS protocol versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
            deadline,
            DOT_DIAL_TIMEOUT,
            resolver,
            dialer,
        )
    }

    #[tokio::test]
    async fn dot_bootstrap_refreshes_before_pool_and_reconnects_with_latest_address() {
        let deadline = Duration::from_millis(40);
        let resolver = Arc::new(DelayedResolver {
            calls: AtomicUsize::new(0),
            deadline,
        });
        let dialer = Arc::new(FakeDialer {
            dials: AtomicUsize::new(0),
            exchanges: Arc::new(AtomicUsize::new(0)),
            targets: Mutex::default(),
            timeouts: Mutex::default(),
            delay: Duration::ZERO,
            connection_delay: Duration::ZERO,
            failures: Vec::new(),
        });
        let upstream = DotUpstream::with_bootstrap_and_dialer(
            "bootstrap-timeout.invalid",
            853,
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("supported TLS protocol versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
            deadline,
            DOT_DIAL_TIMEOUT,
            resolver.clone(),
            dialer.clone(),
        );
        let request = Msg::default();

        assert!(upstream.exchange(&request).await.is_ok());
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
        assert_eq!(
            lock(&dialer.targets).as_slice(),
            &[SocketAddr::from(([127, 0, 0, 1], 853))]
        );

        // The resolver answer changes, but the healthy pooled socket is reused.
        assert!(upstream.exchange(&request).await.is_ok());
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 2);
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);
        assert_eq!(
            lock(&dialer.targets).as_slice(),
            &[SocketAddr::from(([127, 0, 0, 1], 853))]
        );

        // Like Go, a timed-out fresh bootstrap fails before consulting the pool.
        let started = tokio::time::Instant::now();
        assert!(upstream.exchange(&request).await.is_err());
        assert!(started.elapsed() < deadline * 3);
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 3);
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 1);

        // Once bootstrap returns a fresh address, the next Exchange still
        // checks the pool first. Its stale pooled socket fails, so reconnect
        // dials the latest result rather than the original target.
        assert!(upstream.exchange(&request).await.is_ok());
        assert_eq!(resolver.calls.load(Ordering::Relaxed), 4);
        assert_eq!(dialer.dials.load(Ordering::Relaxed), 2);
        assert_eq!(
            lock(&dialer.targets).as_slice(),
            &[
                SocketAddr::from(([127, 0, 0, 1], 853)),
                SocketAddr::from(([127, 0, 0, 4], 853)),
            ]
        );
    }

    #[tokio::test]
    async fn dot_bootstrap_resolver_errors_match_go_wrapping() {
        let resolver = fixed_resolver(Err("resolver refused".to_owned()));
        let dialer = fake_dialer(Duration::ZERO, Duration::ZERO, Vec::new());
        let upstream = upstream_with_fake(Duration::from_millis(50), resolver, dialer);

        let error = upstream.exchange(&Msg::default()).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "getting conn to tls://bootstrap.test:853: dialing \"bootstrap.test:853\": resolving hostname: resolver refused"
        );
    }

    #[tokio::test]
    async fn dot_bootstrap_empty_and_candidate_errors_match_go() {
        let empty = upstream_with_fake(
            Duration::from_millis(50),
            fixed_resolver(Ok(Vec::new())),
            fake_dialer(Duration::ZERO, Duration::ZERO, Vec::new()),
        );
        let error = empty.exchange(&Msg::default()).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "getting conn to tls://bootstrap.test:853: connecting to bootstrap.test: no addresses"
        );

        let candidates = upstream_with_fake(
            Duration::from_millis(50),
            fixed_resolver(Ok(vec![
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            ])),
            fake_dialer(
                Duration::ZERO,
                Duration::ZERO,
                vec![
                    "first candidate failed".to_owned(),
                    "second candidate failed".to_owned(),
                ],
            ),
        );
        let error = candidates.exchange(&Msg::default()).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "getting conn to tls://bootstrap.test:853: connecting to bootstrap.test: first candidate failed\nsecond candidate failed"
        );
    }

    #[tokio::test]
    async fn dot_tls_dial_is_not_capped_by_exchange_deadline() {
        let deadline = Duration::from_millis(40);
        let dialer = fake_dialer(deadline * 2, Duration::ZERO, Vec::new());
        let upstream = upstream_with_fake(
            deadline,
            fixed_resolver(Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])),
            dialer.clone(),
        );
        let started = tokio::time::Instant::now();

        assert!(upstream.exchange(&Msg::default()).await.is_ok());
        assert!(started.elapsed() >= deadline * 2);
        assert_eq!(
            lock(&dialer.timeouts).as_slice(),
            &[(deadline, DOT_DIAL_TIMEOUT)]
        );

        let exchange_deadline = upstream_with_fake(
            deadline,
            fixed_resolver(Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])),
            fake_dialer(Duration::ZERO, deadline * 4, Vec::new()),
        );
        let started = tokio::time::Instant::now();
        assert!(exchange_deadline.exchange(&Msg::default()).await.is_err());
        assert!(started.elapsed() < deadline * 3);
    }
}

async fn connect(
    target: SocketAddr,
    server_name: &str,
    tls: &Arc<ClientConfig>,
    protocol: &str,
) -> Result<TlsStream<TcpStream>, Error> {
    let stream = TcpStream::connect(target)
        .await
        .map_err(|error| Error::new(format!("dialing {protocol} upstream: {error}")))?;
    stream
        .set_nodelay(true)
        .map_err(|error| Error::new(format!("setting {protocol} socket: {error}")))?;
    let server_name = ServerName::try_from(server_name.to_owned())
        .map_err(|error| Error::new(format!("invalid TLS server name: {error}")))?;
    TlsConnector::from(tls.clone())
        .connect(server_name, stream)
        .await
        .map_err(|error| Error::new(format!("TLS handshake: {error}")))
}

async fn connect_dot(
    target: SocketAddr,
    server_name: &str,
    tls: &Arc<ClientConfig>,
    tcp_timeout: Duration,
    tls_timeout: Duration,
) -> Result<TlsStream<TcpStream>, Error> {
    let stream = timeout(tcp_timeout, TcpStream::connect(target))
        .await
        .map_err(|_| Error::new("i/o timeout"))?
        .map_err(|error| Error::new(format!("dialing TLS upstream: {error}")))?;
    stream
        .set_nodelay(true)
        .map_err(|error| Error::new(format!("setting TLS socket: {error}")))?;
    let server_name = ServerName::try_from(server_name.to_owned())
        .map_err(|error| Error::new(format!("invalid TLS server name: {error}")))?;
    timeout(
        tls_timeout,
        TlsConnector::from(tls.clone()).connect(server_name, stream),
    )
    .await
    .map_err(|_| Error::new("i/o timeout"))?
    .map_err(|error| Error::new(format!("TLS handshake: {error}")))
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Upstream for DotUpstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(self.request(request))
    }
}

/// HTTP version used for a DNS-over-HTTPS upstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DohVersion {
    Auto,
    Http1,
    Http2,
    /// Races HTTP/3 against the automatic HTTP/2 then HTTP/1.1 path.
    RaceHttp3,
}

/// dnsproxy's `dohMaxIdleConns`.
const DOH_MAX_IDLE: usize = 2;

/// An established DoH connection.
enum Client {
    Http1(http1::SendRequest<Full<Bytes>>),
    Http2(http2::SendRequest<Full<Bytes>>),
}

/// A DNS-over-HTTPS HTTP/1.1 or HTTP/2 upstream.
pub struct DohUpstream {
    target: SocketAddr,
    server_name: String,
    host: String,
    path: String,
    address: String,
    tls: Arc<ClientConfig>,
    version: DohVersion,
    deadline: Duration,
    /// Either one shared HTTP/2 connection or idle HTTP/1.1 ones.
    idle: Mutex<Vec<Client>>,
    /// Basic authentication from the address's userinfo.
    authorization: Option<HeaderValue>,
}

impl DohUpstream {
    /// Creates a DoH upstream with a resolved server address and explicit HTTP
    /// version. `path` is the handler path, such as `/dns-query`.
    pub fn new(
        target: SocketAddr,
        server_name: impl Into<String>,
        path: &str,
        mut tls: ClientConfig,
        version: DohVersion,
        deadline: Duration,
    ) -> Self {
        let server_name = server_name.into();
        let version = if version == DohVersion::RaceHttp3 {
            DohVersion::Auto
        } else {
            version
        };
        tls.alpn_protocols = match version {
            DohVersion::Auto | DohVersion::RaceHttp3 => {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            }
            DohVersion::Http1 => vec![b"http/1.1".to_vec()],
            DohVersion::Http2 => vec![b"h2".to_vec()],
        };
        let path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        let host = authority(&server_name, target.port());
        Self {
            target,
            address: format!("https://{host}{path}"),
            server_name,
            host,
            path,
            tls: Arc::new(tls),
            version,
            deadline: effective_timeout(deadline),
            idle: Mutex::default(),
            authorization: None,
        }
    }

    /// Sends `userinfo` (`user[:password]`) as Basic authentication.
    pub(crate) fn with_userinfo(mut self, userinfo: &str) -> Self {
        self.authorization = basic_authorization(userinfo);
        self.address = redacted_url(userinfo, &self.host, &self.path);
        self
    }

    /// Whether a TLS connection can be set up, without keeping it.
    pub(crate) async fn probe(&self) -> Result<(), Error> {
        timeout(
            self.deadline,
            connect(self.target, &self.server_name, &self.tls, "doh"),
        )
        .await
        .map_err(|_| Error::new("i/o timeout"))?
        .map(drop)
    }

    async fn request(&self, request: &Msg) -> Result<Msg, Error> {
        let mut wire = request
            .pack()
            .map_err(|error| Error::new(error.to_string()))?;
        wire[..2].copy_from_slice(&0u16.to_be_bytes());
        let encoded = encode_base64url(&wire);
        let separator = if self.path.contains('?') { "&" } else { "?" };
        let target = format!("{}{separator}dns={encoded}", self.path);
        if let Some(mut client) = self.take_client() {
            let attempt = self.send(&mut client, &target);
            if let Ok(Ok(answer)) = timeout(self.deadline, attempt).await {
                self.keep_client(client);
                return answer.into_message(request, &self.address);
            }
            // As dnsproxy resets its HTTP client and tries once more.
            lock(&self.idle).clear();
        }
        let answer = timeout(self.deadline, async {
            let mut client = self.dial().await?;
            let answer = self.send(&mut client, &target).await?;
            self.keep_client(client);
            Ok::<_, Error>(answer)
        })
        .await
        .map_err(|_| Error::new("i/o timeout"))
        .and_then(|result| result)
        .map_err(|error| Error::new(format!("exchanging: requesting {}: {error}", self.address)))?;
        answer.into_message(request, &self.address)
    }

    /// An HTTP/2 connection stays shared; an HTTP/1.1 one is taken out.
    fn take_client(&self) -> Option<Client> {
        let mut idle = lock(&self.idle);
        match idle.last()? {
            Client::Http2(sender) => Some(Client::Http2(sender.clone())),
            Client::Http1(_) => idle.pop(),
        }
    }

    fn keep_client(&self, client: Client) {
        let mut idle = lock(&self.idle);
        let room = match client {
            Client::Http1(_) => idle.len() < DOH_MAX_IDLE,
            Client::Http2(_) => idle.is_empty(),
        };
        if room {
            idle.push(client);
        }
    }

    async fn dial(&self) -> Result<Client, Error> {
        let stream = connect(self.target, &self.server_name, &self.tls, "doh").await?;
        let h2 = match self.version {
            DohVersion::Auto | DohVersion::RaceHttp3 => {
                stream.get_ref().1.alpn_protocol() == Some(b"h2")
            }
            version => version == DohVersion::Http2,
        };
        if h2 {
            let (sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .map_err(|error| Error::new(format!("starting HTTP/2 connection: {error}")))?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(Client::Http2(sender))
        } else {
            let (sender, connection) = http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|error| Error::new(format!("starting HTTP/1 connection: {error}")))?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(Client::Http1(sender))
        }
    }

    /// One request and its whole answer, after which the connection is free.
    async fn send(&self, client: &mut Client, target: &str) -> Result<Answer, Error> {
        let builder = HttpRequest::builder()
            .method(Method::GET)
            .header(ACCEPT, DNS_MESSAGE);
        let builder = match client {
            Client::Http1(_) => builder.uri(target).header(HOST, &self.host),
            Client::Http2(_) => builder.uri(format!("https://{}{target}", self.host)),
        };
        let builder = match &self.authorization {
            Some(value) => builder.header(AUTHORIZATION, value),
            None => builder,
        };
        let request = builder
            .body(Full::new(Bytes::new()))
            .map_err(|error| Error::new(format!("building doh request: {error}")))?;
        let response: Result<HttpResponse<Incoming>, hyper::Error> = match client {
            Client::Http1(sender) => match sender.ready().await {
                Ok(()) => sender.send_request(request).await,
                Err(error) => Err(error),
            },
            Client::Http2(sender) => match sender.ready().await {
                Ok(()) => sender.send_request(request).await,
                Err(error) => Err(error),
            },
        };
        let response =
            response.map_err(|error| Error::new(format!("sending doh request: {error}")))?;
        let status = response.status();
        let packet = Limited::new(response.into_body(), MAX_MSG_SIZE)
            .collect()
            .await
            .map_err(|error| Error::new(format!("reading doh response body: {error}")))?
            .to_bytes();
        Ok(Answer { status, packet })
    }
}

struct Answer {
    status: StatusCode,
    packet: Bytes,
}

impl Answer {
    fn into_message(self, request: &Msg, address: &str) -> Result<Msg, Error> {
        doh_response(request, address, self.status, &self.packet)
    }
}

/// Checks a DoH answer and words the failures as Go does.
pub(crate) fn doh_response(
    request: &Msg,
    address: &str,
    status: StatusCode,
    packet: &[u8],
) -> Result<Msg, Error> {
    if status != StatusCode::OK {
        return Err(Error::new(format!(
            "exchanging: expected status 200, got {} from {address}",
            status.as_u16()
        )));
    }
    let mut response = Msg::unpack(packet).map_err(|error| {
        Error::new(format!(
            "exchanging: unpacking response from {address}: body is {}: {error}",
            String::from_utf8_lossy(packet)
        ))
    })?;
    if response.id != 0 {
        return Err(Error::new(format!(
            "unexpected non-zero id in response: {}",
            response.id
        )));
    }
    response.id = request.id;
    validate_question(request, &response)
        .map_err(|error| Error::new(format!("validating response: {error}")))?;
    Ok(response)
}

/// `user:password` as URL userinfo, percent-decoded, in a Basic header.
pub(crate) fn basic_authorization(userinfo: &str) -> Option<HeaderValue> {
    let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let mut plain = percent_decode(user);
    plain.push(b':');
    plain.extend(percent_decode(password));
    let mut encoded: String = encode_base64url(&plain)
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    while !encoded.len().is_multiple_of(4) {
        encoded.push('=');
    }
    HeaderValue::from_str(&format!("Basic {encoded}")).ok()
}

fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = (bytes[i] == b'%')
            .then(|| text.get(i + 1..i + 3))
            .flatten()
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match hex {
            Some(byte) => {
                output.push(byte);
                i += 3;
            }
            None => {
                output.push(bytes[i]);
                i += 1;
            }
        }
    }
    output
}

/// Go's `url.URL.Redacted`: the password is replaced.
pub(crate) fn redacted_userinfo(userinfo: &str) -> String {
    match userinfo.split_once(':') {
        Some((user, _)) => format!("{user}:xxxxx"),
        None => userinfo.to_owned(),
    }
}

pub(crate) fn redacted_url(userinfo: &str, host: &str, path: &str) -> String {
    format!("https://{}@{host}{path}", redacted_userinfo(userinfo))
}

pub(crate) fn go_io_error(error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        "EOF".to_owned()
    } else {
        error.to_string()
    }
}

impl Upstream for DohUpstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(self.request(request))
    }
}

pub(crate) fn authority(server_name: &str, port: u16) -> String {
    if server_name.starts_with('[') || !server_name.contains(':') {
        format!("{server_name}:{port}")
    } else {
        format!("[{server_name}]:{port}")
    }
}

fn effective_timeout(deadline: Duration) -> Duration {
    if deadline.is_zero() {
        DEFAULT_TIMEOUT
    } else {
        deadline
    }
}
