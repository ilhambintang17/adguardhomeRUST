//! UDP, TCP, DNS-over-TLS, and DNS-over-HTTPS listeners.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use agh_dnsmsg::{MAX_MSG_SIZE, Msg, RCODE_FORMAT_ERROR};
use nix::libc::{in_addr, in_pktinfo, in6_addr, in6_pktinfo};
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg, setsockopt,
    sockopt,
};
use rustls::ServerConfig;
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Interest};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;

use crate::https::serve_https;
use crate::upstream::read_frame;
use crate::{Protocol, Proxy, Request, reply};

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const ACCEPT_RETRY: Duration = Duration::from_millis(100);

#[derive(Debug, Default)]
pub struct ListenerConfig {
    pub udp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
    /// DNS-over-TLS addresses. They need [`ListenerConfig::tls_config`].
    pub tls: Vec<SocketAddr>,
    /// DNS-over-HTTPS addresses (HTTP/1.1 and HTTP/2). They need
    /// [`ListenerConfig::tls_config`].
    pub https: Vec<SocketAddr>,
    /// The certificate for the encrypted listeners. Its ALPN list is used for
    /// DNS-over-TLS only; DNS-over-HTTPS always offers `h2` and `http/1.1`.
    pub tls_config: Option<Arc<ServerConfig>>,
    /// Sockets sharing each UDP address, one receive task per socket. Zero
    /// means one.
    pub udp_sockets: usize,
    /// Zero means no concurrency limit, as in dnsproxy.
    pub max_concurrent: usize,
}

pub struct Listeners {
    pub udp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
    pub tls: Vec<SocketAddr>,
    pub https: Vec<SocketAddr>,
    tasks: JoinSet<()>,
}

impl Listeners {
    /// Stops the listeners and their outstanding connections and exchanges.
    pub async fn shutdown(mut self) {
        self.tasks.shutdown().await;
    }
}

impl Proxy {
    pub async fn listen(self: &Arc<Self>, config: ListenerConfig) -> io::Result<Listeners> {
        let invalid = |message| Err(io::Error::new(io::ErrorKind::InvalidInput, message));
        if config.udp.is_empty()
            && config.tcp.is_empty()
            && config.tls.is_empty()
            && config.https.is_empty()
        {
            return invalid("no listen addresses configured");
        }
        if config.max_concurrent > Semaphore::MAX_PERMITS {
            return invalid("concurrency limit too high");
        }
        if config.tls_config.is_none() && !(config.tls.is_empty() && config.https.is_empty()) {
            return invalid("encrypted listeners need a TLS configuration");
        }
        let semaphore =
            (config.max_concurrent > 0).then(|| Arc::new(Semaphore::new(config.max_concurrent)));
        let mut listeners = Listeners {
            udp: Vec::with_capacity(config.udp.len()),
            tcp: Vec::with_capacity(config.tcp.len()),
            tls: Vec::with_capacity(config.tls.len()),
            https: Vec::with_capacity(config.https.len()),
            tasks: JoinSet::new(),
        };
        // Bind every socket before beginning to accept traffic.
        let count = config.udp_sockets.max(1);
        let mut udp_sockets = Vec::with_capacity(config.udp.len() * count);
        for mut addr in config.udp {
            for index in 0..count {
                let socket = bind_udp(addr, count > 1)?;
                if addr.ip().is_unspecified() {
                    setsockopt(&socket, sockopt::Ipv4PacketInfo, &true)?;
                    if addr.is_ipv6() {
                        setsockopt(&socket, sockopt::Ipv6RecvPacketInfo, &true)?;
                    }
                }
                if index == 0 {
                    // The others must share the port the kernel chose.
                    addr = socket.local_addr()?;
                    listeners.udp.push(addr);
                }
                udp_sockets.push((socket, addr.ip().is_unspecified()));
            }
        }
        let bind_tcp = async |addrs: Vec<SocketAddr>, bound: &mut Vec<SocketAddr>| {
            let mut result = Vec::with_capacity(addrs.len());
            for addr in addrs {
                let listener = TcpListener::bind(addr).await?;
                bound.push(listener.local_addr()?);
                result.push(listener);
            }
            io::Result::Ok(result)
        };
        let tcp = bind_tcp(config.tcp, &mut listeners.tcp).await?;
        let tls = bind_tcp(config.tls, &mut listeners.tls).await?;
        let https = bind_tcp(config.https, &mut listeners.https).await?;

        for (socket, wildcard) in udp_sockets {
            listeners
                .tasks
                .spawn(serve_udp(self.clone(), socket, wildcard, semaphore.clone()));
        }
        for listener in tcp {
            listeners
                .tasks
                .spawn(serve_tcp(self.clone(), listener, None, semaphore.clone()));
        }
        if let Some(tls_config) = config.tls_config {
            let acceptor = TlsAcceptor::from(tls_config.clone());
            for listener in tls {
                listeners.tasks.spawn(serve_tcp(
                    self.clone(),
                    listener,
                    Some(acceptor.clone()),
                    semaphore.clone(),
                ));
            }
            let mut tls_config = ServerConfig::clone(&tls_config);
            tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(tls_config));
            for listener in https {
                listeners
                    .tasks
                    .spawn(serve_https(self.clone(), listener, acceptor.clone()));
            }
        }
        Ok(listeners)
    }
}

fn bind_udp(addr: SocketAddr, shared: bool) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    if shared {
        socket.set_reuse_port(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

async fn acquire(semaphore: Option<&Arc<Semaphore>>) -> Option<OwnedSemaphorePermit> {
    match semaphore {
        Some(semaphore) => semaphore.clone().acquire_owned().await.ok(),
        None => None,
    }
}

async fn serve_udp(
    proxy: Arc<Proxy>,
    socket: UdpSocket,
    wildcard: bool,
    semaphore: Option<Arc<Semaphore>>,
) {
    let Ok(bound) = socket.local_addr() else {
        return;
    };
    let socket = Arc::new(socket);
    let mut children = JoinSet::new();
    let mut buffer = vec![0; MAX_MSG_SIZE];
    let mut ancillary = nix::cmsg_space!(in_pktinfo, in6_pktinfo);
    loop {
        tokio::select! {
            biased;
            _ = children.join_next(), if !children.is_empty() => {}
            incoming = receive(&socket, &mut buffer, &mut ancillary, wildcard, bound) => {
                let Ok((size, peer, local)) = incoming else { return };
                if size == 0 {
                    continue;
                }
                let Some(message) = parse_udp(&buffer[..size]) else { continue };
                let permit = acquire(semaphore.as_ref()).await;
                let proxy = proxy.clone();
                let socket = socket.clone();
                let mut job = Box::pin(async move {
                    let _permit = permit;
                    let response = match message {
                        Ok(message) => proxy
                            .handle(Request {
                                message,
                                protocol: Protocol::Udp,
                                peer,
                                local,
                                custom_upstream: None,
                            })
                            .await,
                        Err(formerr) => Some(formerr),
                    };
                    if let Some(response) = response
                        && let Ok(wire) = response.pack()
                    {
                        let _ = timeout(CONNECTION_TIMEOUT, send(&socket, &wire, peer, local, wildcard)).await;
                    }
                });
                // Blocked and cached names need no I/O besides the reply, so
                // answer them here without waking another worker.
                if poll_once(job.as_mut()) {
                    children.spawn(job);
                }
            }
        }
    }
}

/// Polls a job on the current task. Returns whether it still has work to do.
/// A panic ends only the job, as it does in a spawned task.
fn poll_once(job: Pin<&mut impl Future<Output = ()>>) -> bool {
    let mut context = Context::from_waker(Waker::noop());
    // The job is dropped by the caller when this returns false.
    matches!(
        catch_unwind(AssertUnwindSafe(|| job.poll(&mut context))),
        Ok(Poll::Pending)
    )
}

/// The message to handle, or the FORMERR reply to send, or nothing.
fn parse_udp(packet: &[u8]) -> Option<Result<Msg, Msg>> {
    let mut message = Msg::default();
    if message.unpack_from(packet).is_err() {
        // A failed parse with a nonzero header still gets FORMERR.
        if packet.len() < 12 || packet[..4] == [0; 4] {
            return None;
        }
        return Some(Err(reply(&message, RCODE_FORMAT_ERROR)));
    }
    Some(Ok(message))
}

async fn receive(
    socket: &UdpSocket,
    buffer: &mut [u8],
    ancillary: &mut [u8],
    wildcard: bool,
    bound: SocketAddr,
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    if !wildcard {
        let (size, peer) = socket.recv_from(buffer).await?;
        return Ok((size, peer, bound));
    }
    // Keep the destination from ancillary data so a wildcard listener
    // answers from the interface address the client actually queried.
    socket
        .async_io(Interest::READABLE, || {
            let mut iov = [IoSliceMut::new(buffer)];

            let msg = recvmsg::<SockaddrStorage>(
                socket.as_raw_fd(),
                &mut iov,
                Some(ancillary),
                MsgFlags::empty(),
            )?;
            let addr = msg
                .address
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing UDP peer"))?;
            let peer = addr
                .as_sockaddr_in()
                .copied()
                .map(SocketAddr::from)
                .or_else(|| addr.as_sockaddr_in6().copied().map(SocketAddr::from))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid UDP peer"))?;
            let mut local = bound;
            for control in msg.cmsgs()? {
                match control {
                    ControlMessageOwned::Ipv4PacketInfo(info) => {
                        local = SocketAddr::new(
                            Ipv4Addr::from(info.ipi_addr.s_addr.to_ne_bytes()).into(),
                            bound.port(),
                        );
                    }
                    ControlMessageOwned::Ipv6PacketInfo(info) => {
                        let ip = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                        let zone = if ip.is_unicast_link_local() {
                            info.ipi6_ifindex
                        } else {
                            0
                        };
                        local =
                            SocketAddr::V6(std::net::SocketAddrV6::new(ip, bound.port(), 0, zone));
                    }
                    _ => {}
                }
            }
            Ok((msg.bytes, peer, local))
        })
        .await
}

async fn send(
    socket: &UdpSocket,
    wire: &[u8],
    peer: SocketAddr,
    local: SocketAddr,
    wildcard: bool,
) -> io::Result<usize> {
    if !wildcard || local.ip().is_unspecified() {
        return socket.send_to(wire, peer).await;
    }
    socket
        .async_io(Interest::WRITABLE, || {
            let addr = SockaddrStorage::from(peer);
            let buf = [IoSlice::new(wire)];
            let size = match local {
                SocketAddr::V4(local) => {
                    let info = in_pktinfo {
                        ipi_ifindex: 0,
                        ipi_spec_dst: in_addr {
                            s_addr: u32::from_ne_bytes(local.ip().octets()),
                        },
                        ipi_addr: in_addr { s_addr: 0 },
                    };
                    sendmsg(
                        socket.as_raw_fd(),
                        &buf,
                        &[ControlMessage::Ipv4PacketInfo(&info)],
                        MsgFlags::empty(),
                        Some(&addr),
                    )?
                }
                SocketAddr::V6(local) => {
                    let info = in6_pktinfo {
                        ipi6_addr: in6_addr {
                            s6_addr: local.ip().octets(),
                        },
                        ipi6_ifindex: local.scope_id(),
                    };
                    sendmsg(
                        socket.as_raw_fd(),
                        &buf,
                        &[ControlMessage::Ipv6PacketInfo(&info)],
                        MsgFlags::empty(),
                        Some(&addr),
                    )?
                }
            };
            Ok(size)
        })
        .await
}

async fn serve_tcp(
    proxy: Arc<Proxy>,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    semaphore: Option<Arc<Semaphore>>,
) {
    let mut children = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = children.join_next(), if !children.is_empty() => {}
            incoming = listener.accept() => match incoming {
                Ok((stream, peer)) => {
                    let permit = acquire(semaphore.as_ref()).await;
                    children.spawn(connection(proxy.clone(), stream, peer, tls.clone(), permit));
                }
                // Such as running out of descriptors. dnsproxy gives up on the
                // listener here, which leaves the port closed until a restart.
                Err(_) => sleep(ACCEPT_RETRY).await,
            }
        }
    }
}

async fn connection(
    proxy: Arc<Proxy>,
    stream: TcpStream,
    peer: SocketAddr,
    tls: Option<TlsAcceptor>,
    _permit: Option<OwnedSemaphorePermit>,
) {
    if stream.set_nodelay(true).is_err() {
        return;
    }
    let Ok(local) = stream.local_addr() else {
        return;
    };
    match tls {
        None => serve_stream(proxy, stream, Protocol::Tcp, peer, local).await,
        Some(acceptor) => {
            let Ok(Ok(stream)) = timeout(CONNECTION_TIMEOUT, acceptor.accept(stream)).await else {
                return;
            };
            serve_stream(proxy, stream, Protocol::Tls, peer, local).await;
        }
    }
}

/// Answers length-prefixed queries in order until the peer stops sending.
async fn serve_stream(
    proxy: Arc<Proxy>,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    protocol: Protocol,
    peer: SocketAddr,
    local: SocketAddr,
) {
    // Reads the length and the message with one system call.
    let mut stream = BufReader::with_capacity(1024, stream);
    let mut buffer = Vec::new();
    let mut frame = Vec::new();
    while let Ok(Ok(())) = timeout(CONNECTION_TIMEOUT, read_frame(&mut stream, &mut buffer)).await {
        let Ok(message) = Msg::unpack(&buffer) else {
            return;
        };
        let Some(response) = proxy
            .handle(Request {
                message,
                protocol,
                peer,
                local,
                custom_upstream: None,
            })
            .await
        else {
            continue;
        };
        if response.pack_into(&mut buffer).is_err() {
            return;
        }
        let Ok(length) = u16::try_from(buffer.len()) else {
            return;
        };
        // One buffer, so that TLS sends one record.
        frame.clear();
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&buffer);
        let written = timeout(CONNECTION_TIMEOUT, async {
            stream.write_all(&frame).await?;
            stream.flush().await
        })
        .await;
        if !matches!(written, Ok(Ok(()))) {
            return;
        }
    }
}
