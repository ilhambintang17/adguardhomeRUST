//! Loopback-compatible UDP and TCP DNS listeners.

use std::io::{self, IoSlice, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use agh_dnsmsg::{MAX_MSG_SIZE, Msg, RCODE_FORMAT_ERROR};
use nix::libc::{in_addr, in_pktinfo, in6_addr, in6_pktinfo};
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg, setsockopt,
    sockopt,
};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::upstream::{read_frame, write_frame};
use crate::{Protocol, Proxy, Request, reply};

const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
pub struct ListenerConfig {
    pub udp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
    /// Zero means no concurrency limit, as in dnsproxy.
    pub max_concurrent: usize,
}

pub struct Listeners {
    pub udp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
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
        if config.udp.is_empty() && config.tcp.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no listen addresses configured",
            ));
        }
        if config.max_concurrent > Semaphore::MAX_PERMITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "concurrency limit too high",
            ));
        }
        let semaphore =
            (config.max_concurrent > 0).then(|| Arc::new(Semaphore::new(config.max_concurrent)));
        let mut listeners = Listeners {
            udp: Vec::with_capacity(config.udp.len()),
            tcp: Vec::with_capacity(config.tcp.len()),
            tasks: JoinSet::new(),
        };
        // Bind every socket before beginning to accept traffic.
        let mut udp_sockets = Vec::with_capacity(config.udp.len());
        let mut tcp_listeners = Vec::with_capacity(config.tcp.len());
        for addr in config.udp {
            let socket = UdpSocket::bind(addr).await?;
            if addr.ip().is_unspecified() {
                setsockopt(&socket, sockopt::Ipv4PacketInfo, &true)?;
                if addr.is_ipv6() {
                    setsockopt(&socket, sockopt::Ipv6RecvPacketInfo, &true)?;
                }
            }
            listeners.udp.push(socket.local_addr()?);
            udp_sockets.push((socket, addr.ip().is_unspecified()));
        }
        for addr in config.tcp {
            let listener = TcpListener::bind(addr).await?;
            listeners.tcp.push(listener.local_addr()?);
            tcp_listeners.push(listener);
        }
        for (socket, wildcard) in udp_sockets {
            listeners
                .tasks
                .spawn(serve_udp(self.clone(), socket, wildcard, semaphore.clone()));
        }
        for listener in tcp_listeners {
            listeners
                .tasks
                .spawn(serve_tcp(self.clone(), listener, semaphore.clone()));
        }
        Ok(listeners)
    }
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
                let permit = acquire(semaphore.as_ref()).await;
                let proxy = proxy.clone();
                let socket = socket.clone();
                let packet = buffer[..size].to_vec();
                children.spawn(async move {
                    let _permit = permit;
                    if let Some(message) = handle_udp(&proxy, &packet, peer, local).await
                        && let Ok(wire) = message.pack()
                    {
                        let _ = timeout(CONNECTION_TIMEOUT, send(&socket, &wire, peer, local, wildcard)).await;
                    }
                });
            }
        }
    }
}

async fn handle_udp(
    proxy: &Arc<Proxy>,
    packet: &[u8],
    peer: SocketAddr,
    local: SocketAddr,
) -> Option<Msg> {
    let mut message = Msg::default();
    if message.unpack_from(packet).is_err() {
        // A failed parse with a nonzero header still gets FORMERR.
        if packet.len() < 12 || packet[..4] == [0; 4] {
            return None;
        }
        return Some(reply(&message, RCODE_FORMAT_ERROR));
    }
    proxy
        .handle(Request {
            message,
            protocol: Protocol::Udp,
            peer,
            local,
            custom_upstream: None,
        })
        .await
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

async fn serve_tcp(proxy: Arc<Proxy>, listener: TcpListener, semaphore: Option<Arc<Semaphore>>) {
    let mut children = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = children.join_next(), if !children.is_empty() => {}
            incoming = listener.accept() => {
                let Ok((stream, peer)) = incoming else { return };
                let permit = acquire(semaphore.as_ref()).await;
                children.spawn(connection(proxy.clone(), stream, peer, permit));
            }
        }
    }
}

async fn connection(
    proxy: Arc<Proxy>,
    mut stream: TcpStream,
    peer: SocketAddr,
    _permit: Option<OwnedSemaphorePermit>,
) {
    if stream.set_nodelay(true).is_err() {
        return;
    }
    let Ok(local) = stream.local_addr() else {
        return;
    };
    let mut buffer = Vec::new();
    while let Ok(Ok(())) = timeout(CONNECTION_TIMEOUT, read_frame(&mut stream, &mut buffer)).await {
        let Ok(message) = Msg::unpack(&buffer) else {
            return;
        };
        let Some(response) = proxy
            .handle(Request {
                message,
                protocol: Protocol::Tcp,
                peer,
                local,
                custom_upstream: None,
            })
            .await
        else {
            continue;
        };
        if response.pack_into(&mut buffer).is_err()
            || !matches!(
                timeout(CONNECTION_TIMEOUT, write_frame(&mut stream, &buffer)).await,
                Ok(Ok(()))
            )
        {
            return;
        }
    }
}
