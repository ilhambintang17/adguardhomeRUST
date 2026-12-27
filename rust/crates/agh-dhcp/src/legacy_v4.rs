use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use agh_json::Time;

use crate::config::{V4ServerConf, validate_legacy_v4};
use crate::lease_table::LeaseTable;
use crate::{Error, Lease, Result};

const DHCP_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const DHCP_HEADER_LEN: usize = 236;

/// DHCPv4 configuration for the legacy packet handler.
#[derive(Clone, Debug)]
pub struct LegacyV4Config {
    pub gateway_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub range_start: Ipv4Addr,
    pub range_end: Ipv4Addr,
    pub server_ip: Ipv4Addr,
    pub lease_duration_seconds: u32,
}

/// In-memory DHCPv4 handler for parity tests and the application adapter.
pub struct LegacyV4Server {
    config: LegacyV4Config,
    leases: LeaseTable,
}

impl LegacyV4Server {
    /// Creates a handler and reconstructs its lease bitmap from persisted rows.
    pub fn new(config: LegacyV4Config, leases: Vec<Lease>) -> Result<Self> {
        let conf = V4ServerConf {
            gateway_ip: Some(config.gateway_ip.into()),
            subnet_mask: Some(config.subnet_mask.into()),
            range_start: Some(config.range_start.into()),
            range_end: Some(config.range_end.into()),
        };
        validate_legacy_v4(Some(&conf))?;

        Ok(Self {
            leases: LeaseTable::new(config.range_start, config.range_end, leases),
            config,
        })
    }

    /// Handles one DHCPv4 datagram and returns its DHCP payload, if any.
    pub fn handle_packet(&mut self, packet: &[u8], now: Time) -> Result<Option<Vec<u8>>> {
        let Some(request) = V4Request::parse(packet)? else {
            return Ok(None);
        };
        if request.op != 1 || !matches!(request.hlen, 6 | 8 | 20) {
            return Ok(None);
        }

        let Some(message_type) = request.option(53).and_then(|data| data.first()).copied() else {
            return Ok(None);
        };
        if message_type != 1 {
            return Ok(None);
        }

        let mac = &request.header[28..28 + usize::from(request.hlen)];
        let yiaddr = if let Some(lease) = self.leases.find_mac(mac) {
            match lease.ip {
                std::net::IpAddr::V4(ip) => ip,
                std::net::IpAddr::V6(_) => return Ok(None),
            }
        } else if let Some(ip) = self.leases.allocate_v4(mac.to_vec(), now) {
            ip
        } else {
            Ipv4Addr::UNSPECIFIED
        };

        let reply_type = if yiaddr.is_unspecified() { 6 } else { 2 };
        let mut options = BTreeMap::new();
        options.insert(
            51,
            self.config.lease_duration_seconds.to_be_bytes().to_vec(),
        );
        options.insert(53, vec![reply_type]);
        options.insert(54, self.config.server_ip.octets().to_vec());

        Ok(Some(request.reply(yiaddr, options)))
    }
}

struct V4Request<'a> {
    header: &'a [u8],
    op: u8,
    hlen: u8,
    options: Vec<(u8, &'a [u8])>,
}

impl<'a> V4Request<'a> {
    fn parse(packet: &'a [u8]) -> Result<Option<Self>> {
        if packet.len() < DHCP_HEADER_LEN + 4 {
            return Ok(None);
        }
        if packet[DHCP_HEADER_LEN..DHCP_HEADER_LEN + 4] != DHCP_COOKIE {
            return Ok(None);
        }

        let mut options = Vec::new();
        let mut cursor = DHCP_HEADER_LEN + DHCP_COOKIE.len();
        while cursor < packet.len() {
            let code = packet[cursor];
            cursor += 1;
            match code {
                0 => continue,
                255 => break,
                _ => {}
            }
            let Some(&length) = packet.get(cursor) else {
                return Err(Error::InvalidPacket(
                    "dhcpv4: truncated option length".to_owned(),
                ));
            };
            cursor += 1;
            let end = cursor + usize::from(length);
            let Some(value) = packet.get(cursor..end) else {
                return Err(Error::InvalidPacket(
                    "dhcpv4: truncated option value".to_owned(),
                ));
            };
            options.push((code, value));
            cursor = end;
        }

        Ok(Some(Self {
            header: &packet[..DHCP_HEADER_LEN],
            op: packet[0],
            hlen: packet[2],
            options,
        }))
    }

    fn option(&self, code: u8) -> Option<&'a [u8]> {
        self.options
            .iter()
            .find_map(|(found, value)| (*found == code).then_some(*value))
    }

    fn reply(&self, yiaddr: Ipv4Addr, options: BTreeMap<u8, Vec<u8>>) -> Vec<u8> {
        let mut reply = self.header.to_vec();
        reply[0] = 2;
        reply[16..20].copy_from_slice(&yiaddr.octets());
        reply.extend_from_slice(&DHCP_COOKIE);
        for (code, value) in options {
            let Ok(length) = u8::try_from(value.len()) else {
                continue;
            };
            reply.push(code);
            reply.push(length);
            reply.extend_from_slice(&value);
        }
        reply.push(255);
        reply.resize(reply.len().max(300), 0);

        reply
    }
}
