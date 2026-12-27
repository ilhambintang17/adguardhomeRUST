//! Frames and packets that the service builds itself.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};

use crate::Destination;

/// One datagram or frame that answers a DHCPv4 message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Write {
    /// Sent on the UDP socket.
    Udp(SocketAddrV4),
    /// A whole Ethernet frame for the packet socket, to this hardware address.
    Frame([u8; 6], Vec<u8>),
}

/// What `dhcpConn.WriteTo` sends for one reply, in order. The UDP writes carry
/// the reply itself. The error is the one of the unicast frame, which Go
/// reports after it has broadcast the reply.
pub fn v4_writes(
    destination: &Destination,
    iface_mac: &[u8],
    server_ip: Ipv4Addr,
    subnet_broadcast: Ipv4Addr,
    reply: &[u8],
) -> (Vec<Write>, Option<String>) {
    let broadcast = |port: u16| {
        [Ipv4Addr::BROADCAST, subnet_broadcast].map(|ip| Write::Udp(SocketAddrV4::new(ip, port)))
    };
    match destination {
        Destination::Udp(address) if address.ip().is_broadcast() => {
            (broadcast(address.port()).into(), None)
        }
        Destination::Udp(address) => (vec![Write::Udp(*address)], None),
        Destination::Unicast { mac, yiaddr } => {
            let mut writes = Vec::new();
            let mut error = None;
            match <[u8; 6]>::try_from(mac.as_slice()) {
                Ok(mac) => match <[u8; 6]>::try_from(iface_mac) {
                    Ok(source_mac) => {
                        if let Some(frame) = udp_frame(source_mac, mac, server_ip, *yiaddr, reply) {
                            writes.push(Write::Frame(mac, frame));
                        } else {
                            error = Some("serializing layers: packet exceeds IPv4 maximum length");
                        }
                    }
                    Err(_) => error = Some("serializing layers: invalid src MAC"),
                },
                Err(_) => error = Some("serializing layers: invalid dst MAC"),
            }
            writes.extend(broadcast(68));

            (writes, error.map(|e| format!("writing to: {e}")))
        }
    }
}

/// The Internet checksum.
pub(crate) fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0_u64;
    // Every part but the last has an even length.
    for part in parts {
        for pair in part.chunks(2) {
            let low = pair.get(1).copied().unwrap_or(0);
            sum += u64::from(u16::from_be_bytes([pair[0], low]));
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    !(sum as u16)
}

/// The addresses and ports of a datagram in an Ethernet frame.
pub(crate) struct Datagram {
    pub source_mac: [u8; 6],
    pub dest_mac: [u8; 6],
    pub source: SocketAddrV4,
    pub dest: SocketAddrV4,
}

/// `buildEtherPkt`: a DHCP reply as an Ethernet frame to the client.
pub(crate) fn udp_frame(
    source_mac: [u8; 6],
    dest_mac: [u8; 6],
    source: Ipv4Addr,
    dest: Ipv4Addr,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let datagram = Datagram {
        source_mac,
        dest_mac,
        source: SocketAddrV4::new(source, 67),
        dest: SocketAddrV4::new(dest, 68),
    };

    // Don't fragment.
    frame(&datagram, 0x40, payload)
}

/// `udp4pkt` of `nclient4`: the discovery that looks for other servers, sent
/// without a source address.
pub(crate) fn discovery_frame(
    source_mac: [u8; 6],
    broadcast: Ipv4Addr,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let datagram = Datagram {
        source_mac,
        dest_mac: [0xff; 6],
        source: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 68),
        dest: SocketAddrV4::new(broadcast, 67),
    };

    frame(&datagram, 0, payload)
}

fn frame(datagram: &Datagram, fragment: u8, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = 8_usize.checked_add(payload.len())?;
    let ip_len = 20_usize.checked_add(udp_len)?;
    let udp_len = u16::try_from(udp_len).ok()?;
    let ip_len = u16::try_from(ip_len).ok()?;
    let mut ip = [0_u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
    ip[6] = fragment;
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&datagram.source.ip().octets());
    ip[16..20].copy_from_slice(&datagram.dest.ip().octets());
    let sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());

    let mut udp = [0_u8; 8];
    udp[..2].copy_from_slice(&datagram.source.port().to_be_bytes());
    udp[2..4].copy_from_slice(&datagram.dest.port().to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    let pseudo = [0, 17, (udp_len >> 8) as u8, udp_len as u8];
    let sum = match checksum(&[&ip[12..20], &pseudo, &udp, payload]) {
        0 => 0xffff,
        sum => sum,
    };
    udp[6..8].copy_from_slice(&sum.to_be_bytes());

    let mut frame = Vec::with_capacity(42 + payload.len());
    frame.extend_from_slice(&datagram.dest_mac);
    frame.extend_from_slice(&datagram.source_mac);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&udp);
    frame.extend_from_slice(payload);

    Some(frame)
}

/// The payload of a UDP datagram to `port` in an Ethernet frame, like
/// `BroadcastRawUDPConn.ReadFrom`.
pub(crate) fn udp_payload(frame: &[u8], port: u16) -> Option<&[u8]> {
    let ip = frame.get(14..)?;
    if frame[12..14] != [0x08, 0x00] || ip.len() < 20 || ip[0] >> 4 != 4 || ip[9] != 17 {
        return None;
    }
    let header = usize::from(ip[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if header < 20 {
        return None;
    }
    let udp = ip.get(header..total)?;
    if udp.len() < 8 || udp[2..4] != port.to_be_bytes() {
        return None;
    }

    udp.get(8..)
}

/// `createICMPv6RAPacket` without the checksum. `mac` must be a valid hardware
/// address.
pub(crate) fn router_advertisement(
    managed: bool,
    mtu: u32,
    prefix: Ipv6Addr,
    dns: Ipv6Addr,
    mac: &[u8],
) -> Vec<u8> {
    // Router advertisement, current hop limit 64, router lifetime 1800.
    let mut packet = vec![134, 0, 0, 0, 64, if managed { 0xc0 } else { 0 }];
    packet.extend_from_slice(&1800_u16.to_be_bytes());
    packet.extend_from_slice(&[0; 8]);
    // Prefix information: /64, on link and autonomous, for an hour.
    packet.extend_from_slice(&[3, 4, 64, 0xc0]);
    packet.extend_from_slice(&3600_u32.to_be_bytes());
    packet.extend_from_slice(&3600_u32.to_be_bytes());
    packet.extend_from_slice(&[0; 4]);
    packet.extend_from_slice(&prefix.octets()[..8]);
    packet.extend_from_slice(&[0; 8]);
    packet.extend_from_slice(&[5, 1, 0, 0]);
    packet.extend_from_slice(&mtu.to_be_bytes());
    let units = (mac.len() + 2).div_ceil(8);
    packet.extend_from_slice(&[1, units as u8]);
    packet.extend_from_slice(mac);
    packet.resize(packet.len() + units * 8 - 2 - mac.len(), 0);
    packet.extend_from_slice(&[25, 3, 0, 0]);
    packet.extend_from_slice(&3600_u32.to_be_bytes());
    packet.extend_from_slice(&dns.octets());

    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `TestCreateICMPv6RAPacket`.
    #[test]
    fn router_advertisement_matches_go_test() {
        let dns: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x800, 0x27ff, 0xfe00, 0);
        let prefix = Ipv6Addr::new(0x1234, 0, 0, 0, 0, 0, 0, 0);
        let got = router_advertisement(false, 1500, prefix, dns, &[0x0a, 0, 0x27, 0, 0, 0]);
        let mut want = vec![134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0];
        want.extend_from_slice(&[
            3, 4, 0x40, 0xc0, 0, 0, 0x0e, 0x10, 0, 0, 0x0e, 0x10, 0, 0, 0, 0, 0x12, 0x34,
        ]);
        want.extend_from_slice(&[0; 14]);
        want.extend_from_slice(&[5, 1, 0, 0, 0, 0, 0x05, 0xdc]);
        want.extend_from_slice(&[1, 1, 0x0a, 0, 0x27, 0, 0, 0]);
        want.extend_from_slice(&[25, 3, 0, 0, 0, 0, 0x0e, 0x10]);
        want.extend_from_slice(&dns.octets());
        assert_eq!(got, want);
    }

    #[test]
    fn oversized_unicast_reply_rejects_unrepresentable_frame_length() {
        let destination = Destination::Unicast {
            mac: vec![2, 0, 0, 0, 0, 1],
            yiaddr: Ipv4Addr::new(192, 0, 2, 100),
        };
        let reply = vec![0; 65_508];
        let result = std::panic::catch_unwind(|| {
            v4_writes(
                &destination,
                &[2, 0, 0, 0, 0, 2],
                Ipv4Addr::new(192, 0, 2, 2),
                Ipv4Addr::new(192, 0, 2, 255),
                &reply,
            )
        });

        assert!(result.is_ok(), "oversized frame length must not panic");
        let (writes, error) = result.unwrap();
        assert!(
            error.is_some_and(|error| error.contains("serializing layers")),
            "oversized frame must report a serialization error"
        );
        assert_eq!(writes.len(), 2, "broadcast fallback is still attempted");
        assert!(writes.iter().all(|write| matches!(write, Write::Udp(_))));
    }

    #[test]
    fn frame_checksums_verify() {
        let frame = udp_frame(
            [2, 0, 0, 0, 0, 1],
            [2, 0, 0, 0, 0, 2],
            Ipv4Addr::new(192, 0, 2, 2),
            Ipv4Addr::new(192, 0, 2, 100),
            &[1, 2, 3],
        )
        .expect("small payload fits an IPv4 frame");
        assert_eq!(checksum(&[&frame[14..34]]), 0);
        let pseudo = [0, 17, 0, 11];
        assert_eq!(checksum(&[&frame[26..34], &pseudo, &frame[34..]]), 0);
    }
}
