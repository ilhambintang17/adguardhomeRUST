//! UDP replies from the address the query was sent to, as Go's
//! `dns.ReadFromSessionUDP` and `dns.WriteToSessionUDP` do for wildcard sockets.

use std::{
    io::{self, IoSlice, IoSliceMut},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
};

use nix::{
    libc::{in_addr, in_pktinfo, in6_addr, in6_pktinfo},
    sys::socket::{
        ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg,
        setsockopt, sockopt,
    },
};
use tokio::{io::Interest, net::UdpSocket};

/// The local address a datagram was sent to.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Source {
    V4(Ipv4Addr),
    V6(Ipv6Addr, u32),
}

/// Asks the kernel to report destination addresses.
pub(crate) fn keep_destination(socket: &UdpSocket, bound: SocketAddr) -> io::Result<()> {
    if bound.is_ipv6() {
        setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?;
        // Reports the address of IPv4 datagrams on a dual-stack socket.
        let _ = setsockopt(socket, sockopt::Ipv4PacketInfo, &true);
    } else {
        setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?;
    }
    Ok(())
}

/// Receives a datagram. The source is only reported for wildcard sockets.
pub(crate) async fn receive(
    socket: &UdpSocket,
    buffer: &mut [u8],
    wildcard: bool,
) -> io::Result<(usize, SocketAddr, Option<Source>)> {
    if !wildcard {
        let (size, peer) = socket.recv_from(buffer).await?;
        return Ok((size, peer, None));
    }
    socket
        .async_io(Interest::READABLE, || {
            let mut ancillary = nix::cmsg_space!(in_pktinfo, in6_pktinfo);
            let mut iov = [IoSliceMut::new(buffer)];
            let message = recvmsg::<SockaddrStorage>(
                socket.as_raw_fd(),
                &mut iov,
                Some(&mut ancillary),
                MsgFlags::empty(),
            )?;
            let address = message.address;
            let peer = address
                .as_ref()
                .and_then(|a| a.as_sockaddr_in().copied().map(SocketAddr::from))
                .or_else(|| {
                    address
                        .as_ref()
                        .and_then(|a| a.as_sockaddr_in6().copied().map(SocketAddr::from))
                })
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid UDP peer"))?;
            let mut source = None;
            for control in message.cmsgs()? {
                match control {
                    ControlMessageOwned::Ipv4PacketInfo(info) => {
                        let ip = info.ipi_addr.s_addr.to_ne_bytes();
                        source = Some(Source::V4(ip.into()));
                    }
                    ControlMessageOwned::Ipv6PacketInfo(info) => {
                        let ip = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                        source = Some(match ip.to_ipv4_mapped() {
                            Some(ip) => Source::V4(ip),
                            None if ip.is_unicast_link_local() => Source::V6(ip, info.ipi6_ifindex),
                            None => Source::V6(ip, 0),
                        });
                    }
                    _ => {}
                }
            }
            Ok((message.bytes, peer, source))
        })
        .await
}

/// Sends a datagram, from `source` when it is known.
pub(crate) async fn send(
    socket: &UdpSocket,
    packet: &[u8],
    peer: SocketAddr,
    source: Option<Source>,
) -> io::Result<usize> {
    let Some(source) = source else {
        return socket.send_to(packet, peer).await;
    };
    socket
        .async_io(Interest::WRITABLE, || {
            let address = SockaddrStorage::from(peer);
            let buffers = [IoSlice::new(packet)];
            let fd = socket.as_raw_fd();
            let flags = MsgFlags::empty();
            let size = match source {
                Source::V4(ip) => {
                    let info = in_pktinfo {
                        ipi_ifindex: 0,
                        ipi_spec_dst: in_addr {
                            s_addr: u32::from_ne_bytes(ip.octets()),
                        },
                        ipi_addr: in_addr { s_addr: 0 },
                    };
                    let control = [ControlMessage::Ipv4PacketInfo(&info)];
                    sendmsg(fd, &buffers, &control, flags, Some(&address))?
                }
                Source::V6(ip, interface) => {
                    let info = in6_pktinfo {
                        ipi6_addr: in6_addr {
                            s6_addr: ip.octets(),
                        },
                        ipi6_ifindex: interface,
                    };
                    let control = [ControlMessage::Ipv6PacketInfo(&info)];
                    sendmsg(fd, &buffers, &control, flags, Some(&address))?
                }
            };
            Ok(size)
        })
        .await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn ipv6_packet_info_roundtrip_keeps_loopback_source() {
        let server = UdpSocket::bind("[::1]:0").await.unwrap();
        let local = server.local_addr().unwrap();
        keep_destination(&server, local).unwrap();

        let client = UdpSocket::bind("[::1]:0").await.unwrap();
        client.send_to(b"request", local).await.unwrap();

        let mut request = [0; 16];
        // Exercise the ancillary path without binding a non-loopback address.
        let (size, peer, source) =
            tokio::time::timeout(Duration::from_secs(1), receive(&server, &mut request, true))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&request[..size], b"request");
        let Some(Source::V6(source_ip, interface)) = source else {
            panic!("expected IPv6 packet info, got {source:?}");
        };
        assert_eq!(source_ip, Ipv6Addr::LOCALHOST);
        assert_eq!(interface, 0);

        send(
            &server,
            b"response",
            peer,
            Some(Source::V6(source_ip, interface)),
        )
        .await
        .unwrap();
        let mut response = [0; 16];
        let (size, reply_source) =
            tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut response))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&response[..size], b"response");
        assert_eq!(reply_source.ip(), local.ip());
    }
}
