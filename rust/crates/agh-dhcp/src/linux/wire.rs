//! Frames and packets that the service builds itself.

use std::net::{Ipv4Addr, Ipv6Addr};

/// The Internet checksum.
pub(super) fn checksum(parts: &[&[u8]]) -> u16 {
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

/// `buildEtherPkt`: a DHCP reply as an Ethernet frame to the client.
pub(super) fn udp_frame(
    source_mac: [u8; 6],
    dest_mac: [u8; 6],
    source: Ipv4Addr,
    dest: Ipv4Addr,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len() as u16;
    let mut ip = [0_u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(20 + udp_len).to_be_bytes());
    // Don't fragment.
    ip[6] = 0x40;
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&source.octets());
    ip[16..20].copy_from_slice(&dest.octets());
    let sum = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());

    let mut udp = [0_u8; 8];
    udp[..2].copy_from_slice(&67_u16.to_be_bytes());
    udp[2..4].copy_from_slice(&68_u16.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    let pseudo = [0, 17, (udp_len >> 8) as u8, udp_len as u8];
    let sum = match checksum(&[&ip[12..20], &pseudo, &udp, payload]) {
        0 => 0xffff,
        sum => sum,
    };
    udp[6..8].copy_from_slice(&sum.to_be_bytes());

    let mut frame = Vec::with_capacity(42 + payload.len());
    frame.extend_from_slice(&dest_mac);
    frame.extend_from_slice(&source_mac);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&udp);
    frame.extend_from_slice(payload);

    frame
}

/// `createICMPv6RAPacket` without the checksum. `mac` must be a valid hardware
/// address.
pub(super) fn router_advertisement(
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
    fn frame_checksums_verify() {
        let frame = udp_frame(
            [2, 0, 0, 0, 0, 1],
            [2, 0, 0, 0, 0, 2],
            Ipv4Addr::new(192, 0, 2, 2),
            Ipv4Addr::new(192, 0, 2, 100),
            &[1, 2, 3],
        );
        assert_eq!(checksum(&[&frame[14..34]]), 0);
        let pseudo = [0, 17, 0, 11];
        assert_eq!(checksum(&[&frame[26..34], &pseudo, &frame[34..]]), 0);
    }
}
