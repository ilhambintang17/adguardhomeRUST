//! The search for other DHCP servers, `internal/aghnet/dhcp_unix.go`.

use std::io::{self, Read as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
use std::os::fd::AsFd as _;
use std::time::{Duration, Instant};

use agh_json::Time;
use socket2::{Domain, Socket, Type};

use super::{sys, text, udp_socket};
use crate::host::Iface;
use crate::wire;

/// How long Go waits for each packet.
const WAIT: Duration = Duration::from_secs(3);

/// Reads until `matches` accepts a packet or [`WAIT`] elapses overall.
fn answered(
    mut receive: impl FnMut(&mut [u8], Duration) -> io::Result<usize>,
    mut matches: impl FnMut(&[u8]) -> bool,
) -> Result<bool, String> {
    let deadline = Instant::now() + WAIT;
    let mut buffer = [0; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        match receive(&mut buffer, remaining) {
            Ok(length) if matches(&buffer[..length]) => return Ok(true),
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(err) => return Err(format!("receiving packet: {err}")),
        }
    }
}

/// A transaction number that differs between runs.
fn transaction(now: Time) -> [u8; 4] {
    (now.nanos ^ std::process::id()).to_be_bytes()
}

pub(super) fn v4(iface: &Iface, now: Time) -> Result<bool, String> {
    let (Some(first), Some(mask)) = (iface.v4.first(), iface.v4_mask) else {
        return Err(format!("interface {} has no ipv4 addresses", iface.name));
    };
    let broadcast = Ipv4Addr::from(u32::from(*first) | !u32::from(mask));
    let hostname = nix::unistd::gethostname().map_err(|e| format!("couldn't get hostname: {e}"))?;
    let xid = transaction(now);
    let request = crate::v4::discovery(&iface.mac, xid, &hostname.to_string_lossy());

    // Go sends and receives on a packet socket: a datagram without a source
    // address cannot be sent otherwise.
    let listen = |e: io::Error| format!("couldn't listen on :68: {e}");
    let mac = <[u8; 6]>::try_from(iface.mac.as_slice())
        .map_err(|_| "couldn't listen on :68: invalid hardware address".to_owned())?;
    let mut socket = Socket::new(Domain::PACKET, Type::RAW, None).map_err(listen)?;
    sys::bind_packet(socket.as_fd(), iface.index).map_err(listen)?;
    socket.set_read_timeout(Some(WAIT)).map_err(listen)?;

    let frame = wire::discovery_frame(mac, broadcast, &request)
        .ok_or_else(|| "building DHCPv4 discovery frame: packet too large".to_owned())?;
    sys::send_frame(socket.as_fd(), iface.index, [0xff; 6], &frame)
        .map_err(|e| format!("couldn't send a packet to {broadcast}:67: {e}"))?;

    answered(
        |buffer, timeout| {
            socket.set_read_timeout(Some(timeout))?;
            socket.read(buffer)
        },
        |frame| {
            wire::udp_payload(frame, 68)
                .is_some_and(|data| crate::v4::is_offer(data, &iface.mac, xid))
        },
    )
}

pub(super) fn v6(iface: &Iface, now: Time) -> Result<bool, String> {
    if iface.v6.is_empty() {
        return Err(format!("interface {} has no ipv6 addresses", iface.name));
    }
    if iface.mac.len() < 4 {
        return Err(
            "dhcpv6: dhcpv6.NewSolicit: short hardware addrss: less than 4 bytes".to_owned(),
        );
    }
    let [_, a, b, c] = transaction(now);
    let time = (now.unix - 946_684_800) as u32;
    let request = crate::v6::solicit(&iface.mac, [a, b, c], time);

    let socket = udp_socket(&iface.name, (Ipv6Addr::UNSPECIFIED, 546).into())
        .map_err(|e| format!("dhcpv6: Couldn't listen on :546: {e}"))?;
    let servers = SocketAddrV6::new(
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2),
        547,
        0,
        iface.index,
    );
    socket.set_read_timeout(Some(WAIT)).map_err(text)?;
    socket
        .send_to(&request, servers)
        .map_err(|e| format!("dhcpv6: Couldn't send a packet to [ff02::1:2]:547: {e}"))?;

    answered(
        |buffer, timeout| {
            socket.set_read_timeout(Some(timeout))?;
            socket.recv(buffer)
        },
        |data| crate::v6::is_advertise(data, &request),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answered_has_total_deadline_when_irrelevant_packets_keep_arriving() {
        let started = std::time::Instant::now();
        let mut packets = 0;
        let result = answered(
            |_, _| {
                packets += 1;
                if packets > 10 {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                std::thread::sleep(Duration::from_millis(500));
                Ok(0)
            },
            |_| false,
        );

        assert_eq!(result, Ok(false));
        assert!(
            packets < 10,
            "the overall deadline must stop the packet loop"
        );
        assert!(
            started.elapsed() < Duration::from_millis(4_500),
            "ignored packets extended the check beyond its total deadline"
        );
    }
}
