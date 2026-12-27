//! The sockets and interfaces of Linux.

mod check;
mod sys;
mod wire;

use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::fd::AsFd as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::ifaddrs::getifaddrs;
use nix::net::if_::{InterfaceFlags, if_nametoindex};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::host::{Host, Iface, RaParams, Running, StaticIpError};
use crate::{ConflictProbe, Destination, Dhcp};

/// How often a listener looks whether it has to stop.
const POLL: Duration = Duration::from_millis(100);

/// The system settings that other parts of the application own.
pub trait SystemNet: Send + Sync + 'static {
    fn has_static_ip(&self, iface: &str) -> Result<bool, StaticIpError>;
    fn set_static_ip(&self, iface: &str) -> Result<(), String>;
    fn gateway_ip(&self, iface: &str) -> Option<Ipv4Addr>;
    fn log_error(&self, message: &str);
}

/// [`Host`] on Linux. The sockets need `CAP_NET_RAW` and ports below 1024.
pub struct LinuxHost {
    system: Box<dyn SystemNet>,
}

impl LinuxHost {
    pub fn new(system: impl SystemNet) -> Self {
        Self {
            system: Box::new(system),
        }
    }
}

struct Worker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    fn spawn(name: &str, mut step: impl FnMut() + Send + 'static) -> Result<Box<dyn Running>, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                while !stopped.load(Ordering::Acquire) {
                    step();
                }
            })
            .map_err(text)?;

        Ok(Box::new(Self {
            stop,
            thread: Some(thread),
        }))
    }
}

impl Running for Worker {}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take()
            && thread.thread().id() != thread::current().id()
        {
            // A panic of the listener has nowhere to go here.
            let _ = thread.join();
        }
    }
}

fn text(err: impl std::fmt::Display) -> String {
    err.to_string()
}

/// A datagram socket bound to the interface and `address`.
fn udp_socket(iface: &str, address: SocketAddr) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(address), Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    } else {
        socket.set_broadcast(true)?;
    }
    socket.bind_device(Some(iface.as_bytes()))?;
    socket.bind(&SockAddr::from(address))?;
    socket.set_read_timeout(Some(POLL))?;

    Ok(socket.into())
}

/// Sends the reply like `dhcpConn.WriteTo`.
fn send_v4(
    udp: &UdpSocket,
    raw: &Socket,
    iface: &Iface,
    source: Ipv4Addr,
    subnet_broadcast: Ipv4Addr,
    destination: Destination,
    payload: &[u8],
) -> Result<(), String> {
    let broadcast = |port: u16| -> io::Result<()> {
        udp.send_to(payload, (Ipv4Addr::BROADCAST, port))?;
        udp.send_to(payload, (subnet_broadcast, port))?;
        Ok(())
    };
    match destination {
        Destination::Udp(address) if address.ip().is_broadcast() => {
            broadcast(address.port()).map_err(text)
        }
        Destination::Udp(address) => udp.send_to(payload, address).map(drop).map_err(text),
        Destination::Unicast { mac, yiaddr } => {
            let unicast = <[u8; 6]>::try_from(mac.as_slice())
                .map_err(|_| "serializing layers: invalid dst MAC".to_owned())
                .and_then(|mac| {
                    let source_mac = <[u8; 6]>::try_from(iface.mac.as_slice())
                        .map_err(|_| "serializing layers: invalid src MAC".to_owned())?;
                    let frame = wire::udp_frame(source_mac, mac, source, yiaddr, payload);
                    sys::send_frame(raw.as_fd(), iface.index, mac, &frame).map_err(text)
                });
            broadcast(68).map_err(text)?;
            unicast.map_err(|e| format!("writing to: {e}"))
        }
    }
}

impl Host for LinuxHost {
    fn interfaces(&self) -> Result<Vec<Iface>, String> {
        let query = Socket::new(Domain::IPV4, Type::DGRAM, None).map_err(text)?;
        let mut found: BTreeMap<u32, Iface> = BTreeMap::new();
        for entry in getifaddrs().map_err(text)? {
            let name = entry.interface_name;
            let index = if_nametoindex(name.as_str()).map_err(text)?;
            let iface = found.entry(index).or_insert_with(|| Iface {
                mtu: sys::mtu(query.as_fd(), &name).unwrap_or(0),
                name: name.clone(),
                index,
                flags: flags_text(entry.flags),
                loopback: entry.flags.contains(InterfaceFlags::IFF_LOOPBACK),
                broadcast: entry.flags.contains(InterfaceFlags::IFF_BROADCAST),
                ..Iface::default()
            });
            let Some(address) = entry.address else {
                continue;
            };
            if let Some(link) = address.as_link_addr()
                && let Some(mac) = link.addr()
                && mac != [0; 6]
            {
                iface.mac = mac.to_vec();
            } else if let Some(v4) = address.as_sockaddr_in() {
                if iface.v4.is_empty() {
                    iface.v4_mask = entry
                        .netmask
                        .as_ref()
                        .and_then(|m| m.as_sockaddr_in())
                        .map(|m| m.ip());
                }
                iface.v4.push(v4.ip());
            } else if let Some(v6) = address.as_sockaddr_in6() {
                iface.v6.push(v6.ip());
            }
        }

        Ok(found.into_values().collect())
    }

    fn listen_v4(
        &self,
        dhcp: Arc<Dhcp>,
        iface: &Iface,
        server_ip: Ipv4Addr,
        broadcast_ip: Ipv4Addr,
    ) -> Result<Box<dyn Running>, String> {
        // Only used to send, so it takes no protocol and receives nothing.
        let raw = Socket::new(Domain::PACKET, Type::RAW, None)
            .map_err(|e| format!("creating raw udp connection: {e}"))?;
        let udp = udp_socket(&iface.name, (Ipv4Addr::UNSPECIFIED, 67).into())
            .map_err(|e| format!("creating ipv4 udp connection: {e}"))?;
        let iface = iface.clone();
        let mut buffer = vec![0; 1 << 16];
        Worker::spawn("dhcpv4", move || {
            let Ok((length, peer)) = udp.recv_from(&mut buffer) else {
                return;
            };
            let SocketAddr::V4(mut peer) = peer else {
                return;
            };
            if peer.ip().is_unspecified() {
                peer = SocketAddrV4::new(Ipv4Addr::BROADCAST, peer.port());
            }
            let Some((destination, payload)) = dhcp.handle_v4(&buffer[..length], peer) else {
                return;
            };
            let sent = send_v4(&udp, &raw, &iface, server_ip, broadcast_ip, destination, &payload);
            if let Err(err) = sent {
                dhcp.host.log_error(&format!("dhcpv4: conn.Write failed: {err}"));
            }
        })
    }

    fn listen_v6(&self, dhcp: Arc<Dhcp>, iface: &Iface) -> Result<Box<dyn Running>, String> {
        let udp = udp_socket(&iface.name, (Ipv6Addr::UNSPECIFIED, 547).into()).map_err(text)?;
        for group in [
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2),
            Ipv6Addr::new(0xff05, 0, 0, 0, 0, 0, 1, 3),
        ] {
            udp.join_multicast_v6(&group, iface.index).map_err(text)?;
        }
        let mut buffer = vec![0; 1 << 16];
        Worker::spawn("dhcpv6", move || {
            let Ok((length, peer)) = udp.recv_from(&mut buffer) else {
                return;
            };
            let Some(payload) = dhcp.handle_v6(&buffer[..length]) else {
                return;
            };
            if let Err(err) = udp.send_to(&payload, peer) {
                dhcp.host
                    .log_error(&format!("dhcpv6: conn.Write to {peer} failed: {err}"));
            }
        })
    }

    fn advertise(&self, iface: &Iface, params: RaParams) -> Result<Box<dyn Running>, String> {
        let packet = wire::router_advertisement(
            !params.slaac_only,
            iface.mtu,
            params.prefix,
            params.dns,
            &iface.mac,
        );
        let listen = |e: io::Error| format!("dhcpv6 ra: icmp.ListenPacket: {e}");
        let socket =
            Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)).map_err(listen)?;
        let scope = if params.source.is_unicast_link_local() {
            iface.index
        } else {
            0
        };
        socket
            .bind(&SockAddr::from(SocketAddrV6::new(params.source, 0, 0, scope)))
            .map_err(listen)?;
        socket.set_unicast_hops_v6(255).map_err(text)?;
        socket.set_multicast_hops_v6(255).map_err(text)?;
        socket.set_multicast_if_v6(iface.index).map_err(text)?;
        let all_nodes = SocketAddrV6::new(
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
            0,
            0,
            iface.index,
        );
        let all_nodes = SockAddr::from(all_nodes);
        let mut next = Instant::now();
        Worker::spawn("dhcpv6-ra", move || {
            if Instant::now() < next {
                thread::sleep(POLL);
                return;
            }
            next += Duration::from_secs(1);
            // A failed advertisement is sent again a second later.
            let _ = socket.send_to(&packet, &all_nodes);
        })
    }

    fn probe(&self, timeout_ms: u32) -> ConflictProbe {
        let timeout = Duration::from_millis(timeout_ms.into());

        // An address that cannot be probed counts as free.
        Box::new(move |target| !ping(target, timeout).unwrap_or(false))
    }

    fn check_other_dhcp(&self, iface: &str) -> (Result<bool, String>, Result<bool, String>) {
        match self.interface(iface) {
            Ok(iface) => (check::v4(&iface, self.now()), check::v6(&iface, self.now())),
            Err(err) => {
                let err = format!("couldn't find interface by name {iface}: {err}");
                (Err(err.clone()), Err(err))
            }
        }
    }

    fn has_static_ip(&self, iface: &str) -> Result<bool, StaticIpError> {
        self.system.has_static_ip(iface)
    }

    fn set_static_ip(&self, iface: &str) -> Result<(), String> {
        self.system.set_static_ip(iface)
    }

    fn subnet_text(&self, iface: &str) -> String {
        self.interface(iface)
            .ok()
            .and_then(|i| {
                let bits = u32::from(i.v4_mask?).leading_ones();
                Some(format!("{}/{bits}", i.v4.first()?))
            })
            .unwrap_or_else(|| "invalid Prefix".to_owned())
    }

    fn gateway_ip(&self, iface: &str) -> Option<Ipv4Addr> {
        self.system.gateway_ip(iface)
    }

    fn log_error(&self, message: &str) {
        self.system.log_error(message);
    }
}

fn flags_text(flags: InterfaceFlags) -> String {
    let names = [
        (InterfaceFlags::IFF_UP, "up"),
        (InterfaceFlags::IFF_BROADCAST, "broadcast"),
        (InterfaceFlags::IFF_LOOPBACK, "loopback"),
        (InterfaceFlags::IFF_POINTOPOINT, "pointtopoint"),
        (InterfaceFlags::IFF_MULTICAST, "multicast"),
        (InterfaceFlags::IFF_RUNNING, "running"),
    ];
    let set: Vec<_> = names
        .iter()
        .filter(|(flag, _)| flags.contains(*flag))
        .map(|(_, name)| *name)
        .collect();

    set.join("|")
}

/// Sends one ICMP echo request and reports whether `target` answered.
fn ping(target: Ipv4Addr, timeout: Duration) -> io::Result<bool> {
    let mut socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
    // Only datagrams from the target arrive.
    socket.connect(&SockAddr::from(SocketAddrV4::new(target, 0)))?;
    let id = (std::process::id() as u16).to_be_bytes();
    let mut request = [8, 0, 0, 0, id[0], id[1], 0, 1];
    let sum = wire::checksum(&[&request]);
    request[2..4].copy_from_slice(&sum.to_be_bytes());
    socket.send(&request)?;

    let deadline = Instant::now() + timeout;
    let mut buffer = [0; 1500];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        socket.set_read_timeout(Some(left))?;
        let length = match socket.read(&mut buffer) {
            Ok(length) => length,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(err) => return Err(err),
        };
        // The datagram begins with the IP header.
        let header = usize::from(buffer[0] & 0x0f) * 4;
        let reply = buffer[..length].get(header..header + 8);
        if reply.is_some_and(|r| r[0] == 0 && r[4..6] == id) {
            return Ok(true);
        }
    }
}
