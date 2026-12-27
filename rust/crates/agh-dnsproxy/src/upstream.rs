//! Plain DNS transport and the shared upstream interface.

use std::fmt::{self, Display, Formatter};
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use agh_dnscrypt::{
    Client as DnsCryptClient, Stamp, StampProtocol, Transport as DnsCryptTransport,
};
use agh_dnsmsg::{MAX_MSG_SIZE, MIN_MSG_SIZE, Msg, type_text};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Exchange<'a> = Pin<Box<dyn Future<Output = Result<Msg, Error>> + Send + 'a>>;

/// A resolver transport. An implementation restores the caller's message ID and
/// validates upstream replies before returning them.
pub trait Upstream: Send + Sync {
    fn address(&self) -> &str;
    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a>;
}

#[derive(Debug)]
pub struct PlainUpstream {
    target: SocketAddr,
    address: String,
    deadline: Duration,
    tcp: bool,
}

impl PlainUpstream {
    pub fn udp(target: SocketAddr, deadline: Duration) -> Self {
        Self {
            target,
            address: target.to_string(),
            deadline,
            tcp: false,
        }
    }

    pub fn tcp(target: SocketAddr, deadline: Duration) -> Self {
        Self {
            target,
            address: format!("tcp://{target}"),
            deadline,
            tcp: true,
        }
    }

    fn effective_timeout(&self) -> Duration {
        if self.deadline.is_zero() {
            Duration::from_secs(2)
        } else {
            self.deadline
        }
    }

    async fn request(&self, request: &Msg) -> Result<Msg, Error> {
        let mut wire = request
            .pack()
            .map_err(|error| Error::new(error.to_string()))?;
        // The kernel supplies entropy for every socket exchange.  Do not send
        // queries if the OS cannot provide a fresh ID.
        let mut id = [0; 2];
        getrandom::fill(&mut id)
            .map_err(|err| Error::new(format!("generating upstream DNS ID: {err}")))?;
        wire[..2].copy_from_slice(&id);
        let expected_id = u16::from_be_bytes(id);

        let response = if self.tcp {
            self.query(request, &wire, expected_id, true).await?
        } else {
            let response = self.query(request, &wire, expected_id, false).await;
            match response {
                Ok(resp) if !resp.truncated => resp,
                Ok(_) | Err(QueryError::Question(_)) => {
                    getrandom::fill(&mut id)
                        .map_err(|err| Error::new(format!("generating upstream DNS ID: {err}")))?;
                    wire[..2].copy_from_slice(&id);
                    self.query(request, &wire, u16::from_be_bytes(id), true)
                        .await?
                }
                Err(err) => return Err(err.into()),
            }
        };
        let mut response = response;
        response.id = request.id;
        Ok(response)
    }

    async fn query(
        &self,
        request: &Msg,
        wire: &[u8],
        id: u16,
        tcp: bool,
    ) -> Result<Msg, QueryError> {
        let network = if tcp { "tcp" } else { "udp" };
        for attempt in 0..2 {
            let exchange = timeout(self.effective_timeout(), async {
                if tcp {
                    self.query_tcp(wire).await
                } else {
                    self.query_udp(wire, request, id).await
                }
            })
            .await;
            match exchange {
                Ok(Ok(resp)) => {
                    if resp.id != id {
                        return Err(QueryError::Other(Error::new(format!(
                            "exchanging with {} over {network}: dns: id mismatch",
                            self.address
                        ))));
                    }
                    if !resp.response {
                        return Err(QueryError::Other(Error::new(
                            "dns: upstream returned a query",
                        )));
                    }
                    validate_question(request, &resp).map_err(QueryError::Question)?;
                    return Ok(resp);
                }
                Ok(Err(err)) if attempt == 1 || !err.retry() => {
                    return Err(QueryError::Other(Error::new(format!(
                        "exchanging with {} over {network}: {err}",
                        self.address
                    ))));
                }
                Err(_) if attempt == 1 => {
                    return Err(QueryError::Other(Error::new(format!(
                        "exchanging with {} over {network}: i/o timeout",
                        self.address
                    ))));
                }
                Ok(Err(_)) | Err(_) => {}
            }
        }
        unreachable!("attempt two either succeeds or returns the error")
    }

    async fn query_tcp(&self, wire: &[u8]) -> Result<Msg, ReadError> {
        let mut conn = TcpStream::connect(self.target).await?;
        conn.set_nodelay(true)?;
        write_frame(&mut conn, wire).await?;
        let mut packet = Vec::new();
        read_frame(&mut conn, &mut packet).await?;
        Msg::unpack(&packet).map_err(ReadError::Packet)
    }

    async fn query_udp(&self, wire: &[u8], request: &Msg, id: u16) -> Result<Msg, ReadError> {
        let host = match self.target {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        // Send before registering with the runtime: a socket it just learned
        // of counts as not writable until the next poll of the kernel.
        let socket = std::net::UdpSocket::bind(SocketAddr::new(host, 0))?;
        socket.connect(self.target)?;
        socket.set_nonblocking(true)?;
        socket.send(wire)?;
        let socket = UdpSocket::from_std(socket)?;
        let limit = request.edns0().map_or(MIN_MSG_SIZE, |opt| {
            usize::from(opt.udp_size()).max(MIN_MSG_SIZE)
        });
        let mut packet = vec![0; limit];
        loop {
            let size = socket.recv(&mut packet).await?;
            let mut msg = Msg::default();
            let parsed = msg.unpack_from(&packet[..size]);
            if parsed.is_ok() && msg.id != id {
                continue;
            }
            if msg.truncated && msg.response && msg.id == id {
                return Ok(msg);
            }
            return parsed.map(|()| msg).map_err(ReadError::Packet);
            // UDP exchange ignores responses with the wrong ID and waits for
            // another response, up to the attempt's deadline.
        }
    }
}

impl Upstream for PlainUpstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(self.request(request))
    }
}

/// A DNSCrypt resolver configured with a DNS stamp.
#[derive(Clone, Debug)]
pub struct DnsCryptUpstream {
    stamp: Stamp,
    transport: DnsCryptTransport,
    udp_size: usize,
    deadline: Duration,
    client: std::sync::Arc<tokio::sync::Mutex<Option<DnsCryptClient>>>,
    address: String,
}

impl DnsCryptUpstream {
    /// Connects to a DNSCrypt `sdns://` stamp and verifies its resolver
    /// certificate before the upstream can be used.
    pub async fn from_stamp(
        text: &str,
        transport: DnsCryptTransport,
        udp_size: usize,
        deadline: Duration,
    ) -> Result<Self, Error> {
        let stamp = Stamp::decode(text).map_err(|error| Error::new(error.to_string()))?;
        if stamp.protocol != StampProtocol::DnsCrypt {
            return Err(Error::new("invalid stamp"));
        }
        Ok(Self {
            stamp,
            transport,
            udp_size,
            deadline: if deadline.is_zero() {
                Duration::from_secs(2)
            } else {
                deadline
            },
            client: std::sync::Arc::new(tokio::sync::Mutex::new(None)),
            address: text.to_owned(),
        })
    }

    async fn request(&self, request: &Msg) -> Result<Msg, Error> {
        let client = {
            let mut cached = self.client.lock().await;
            if cached.is_none() {
                *cached = Some(
                    DnsCryptClient::connect(
                        &self.stamp,
                        self.transport,
                        self.udp_size,
                        self.deadline,
                    )
                    .await
                    .map_err(|error| Error::new(error.to_string()))?,
                );
            }
            cached
                .as_ref()
                .cloned()
                .ok_or_else(|| Error::new("DNSCrypt client initialization failed"))?
        };
        let mut response = client
            .exchange(request)
            .await
            .map_err(|error| Error::new(error.to_string()))?;
        if response.truncated {
            let tcp = DnsCryptClient::connect(
                &self.stamp,
                DnsCryptTransport::Tcp,
                self.udp_size,
                self.deadline,
            )
            .await
            .map_err(|error| Error::new(error.to_string()))?;
            response = tcp
                .exchange(request)
                .await
                .map_err(|error| Error::new(error.to_string()))?;
        }
        if !response.response {
            return Err(Error::new("dns: upstream returned a query"));
        }
        validate_question(request, &response)?;
        response.id = request.id;
        Ok(response)
    }
}

impl Upstream for DnsCryptUpstream {
    fn address(&self) -> &str {
        &self.address
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(self.request(request))
    }
}

#[derive(Debug)]
enum QueryError {
    Question(Error),
    Other(Error),
}

impl From<QueryError> for Error {
    fn from(value: QueryError) -> Self {
        match value {
            QueryError::Question(err) | QueryError::Other(err) => err,
        }
    }
}

#[derive(Debug)]
enum ReadError {
    Io(io::Error),
    Packet(agh_dnsmsg::Error),
}

impl ReadError {
    fn retry(&self) -> bool {
        matches!(self, Self::Io(_))
    }
}

impl Display for ReadError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => err.fmt(f),
            Self::Packet(err) => err.fmt(f),
        }
    }
}

impl From<io::Error> for ReadError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

pub(crate) fn validate_question(request: &Msg, response: &Msg) -> Result<(), Error> {
    let [response] = response.question.as_slice() else {
        return Err(Error::new(format!(
            "bad question section: only 1 question allowed; got {}",
            response.question.len()
        )));
    };
    let [request] = request.question.as_slice() else {
        return Err(Error::new(
            "bad question section: request must have exactly 1 question",
        ));
    };
    if response.qtype != request.qtype {
        return Err(Error::new(format!(
            "bad question section: mismatched type {}",
            type_text(response.qtype)
        )));
    }
    if !response.name.eq_ignore_ascii_case(&request.name) {
        return Err(Error::new(format!(
            "bad question section: mismatched name {:?}",
            String::from_utf8_lossy(&response.name)
        )));
    }
    Ok(())
}

pub(crate) async fn read_frame(
    stream: &mut (impl AsyncRead + Unpin),
    buffer: &mut Vec<u8>,
) -> io::Result<()> {
    let length = usize::from(stream.read_u16().await?);
    buffer.resize(length, 0);
    stream.read_exact(buffer).await?;
    Ok(())
}

pub(crate) async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    buffer: &[u8],
) -> io::Result<()> {
    if buffer.len() > MAX_MSG_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dns: message overflows buffer",
        ));
    }
    let prefix = (buffer.len() as u16).to_be_bytes();
    let count = stream
        .write_vectored(&[IoSlice::new(&prefix), IoSlice::new(buffer)])
        .await?;
    if count < prefix.len() {
        stream.write_all(&prefix[count..]).await?;
    }
    stream
        .write_all(&buffer[count.saturating_sub(prefix.len())..])
        .await
}
