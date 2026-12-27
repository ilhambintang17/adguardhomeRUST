//! The search for other DHCP servers, `internal/aghnet/dhcp_unix.go`.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6, UdpSocket};
use std::time::Duration;

use agh_json::Time;

use super::{text, udp_socket};
use crate::host::Iface;

/// How long Go waits for each packet.
const WAIT: Duration = Duration::from_secs(3);

/// Reads until `matches` accepts a datagram or none arrives for [`WAIT`].
fn answered(socket: &UdpSocket, mut matches: impl FnMut(&[u8]) -> bool) -> Result<bool, String> {
    socket.set_read_timeout(Some(WAIT)).map_err(text)?;
    let mut buffer = [0; 4096];
    loop {
        match socket.recv(&mut buffer) {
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

    let socket = udp_socket(&iface.name, (Ipv4Addr::UNSPECIFIED, 68).into())
        .map_err(|e| format!("couldn't listen on :68: {e}"))?;
    socket
        .send_to(&request, (broadcast, 67))
        .map_err(|e| format!("couldn't send a packet to {broadcast}:67: {e}"))?;

    answered(&socket, |data| crate::v4::is_offer(data, &iface.mac, xid))
}

pub(super) fn v6(iface: &Iface, now: Time) -> Result<bool, String> {
    if iface.v6.is_empty() {
        return Err(format!("interface {} has no ipv6 addresses", iface.name));
    }
    if iface.mac.len() < 4 {
        return Err("dhcpv6: dhcpv6.NewSolicit: short hardware addrss: less than 4 bytes".to_owned());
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
    socket
        .send_to(&request, servers)
        .map_err(|e| format!("dhcpv6: Couldn't send a packet to [ff02::1:2]:547: {e}"))?;

    answered(&socket, |data| crate::v6::is_advertise(data, &request))
}
