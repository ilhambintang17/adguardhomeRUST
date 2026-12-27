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
    pub options: Vec<String>,
}

/// In-memory DHCPv4 handler for parity tests and the application adapter.
pub struct LegacyV4Server {
    config: LegacyV4Config,
    leases: LeaseTable,
    explicit_options: BTreeMap<u8, Option<Vec<u8>>>,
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

        let explicit_options = config
            .options
            .iter()
            .filter_map(|option| parse_legacy_option(option))
            .collect();

        Ok(Self {
            leases: LeaseTable::new(config.range_start, config.range_end, leases),
            config,
            explicit_options,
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
        let mac = &request.header[28..28 + usize::from(request.hlen)];
        match message_type {
            1 => {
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

                Ok(Some(self.basic_reply(
                    &request,
                    yiaddr,
                    reply_type,
                    reply_type == 2,
                )))
            }
            3 => self.handle_request(&request, mac, now),
            4 => self.handle_decline(&request, mac, now),
            7 => self.handle_release(&request, mac),
            _ => Ok(None),
        }
    }

    fn handle_decline(
        &mut self,
        request: &V4Request<'_>,
        mac: &[u8],
        now: Time,
    ) -> Result<Option<Vec<u8>>> {
        let requested = request.option_ipv4(50).unwrap_or_else(|| request.ciaddr());
        let removed = match self.leases.remove_dynamic_v4(mac, requested) {
            Ok(removed) => removed,
            Err(_) => {
                return Ok(Some(self.basic_reply(
                    request,
                    Ipv4Addr::UNSPECIFIED,
                    6,
                    false,
                )));
            }
        };

        if removed.is_none() {
            let mut options = self.base_options(5);
            options.remove(&53);
            self.apply_options(request, &mut options);

            return Ok(Some(request.reply(Ipv4Addr::UNSPECIFIED, options)));
        }

        let yiaddr = if let Some(old) = removed {
            if let Some(ip) = self.leases.allocate_v4(mac.to_vec(), now) {
                self.leases.commit_v4(
                    mac,
                    old.hostname,
                    lease_expiry(now, self.config.lease_duration_seconds),
                );
                ip
            } else {
                Ipv4Addr::UNSPECIFIED
            }
        } else {
            Ipv4Addr::UNSPECIFIED
        };

        Ok(Some(self.basic_reply(request, yiaddr, 5, true)))
    }

    fn handle_release(&mut self, request: &V4Request<'_>, mac: &[u8]) -> Result<Option<Vec<u8>>> {
        let requested = request.option_ipv4(50).unwrap_or_else(|| request.ciaddr());
        if self.leases.remove_dynamic_v4(mac, requested).is_err() {
            return Ok(Some(self.basic_reply(
                request,
                Ipv4Addr::UNSPECIFIED,
                6,
                false,
            )));
        }

        Ok(Some(self.basic_reply(
            request,
            Ipv4Addr::UNSPECIFIED,
            5,
            true,
        )))
    }

    fn handle_request(
        &mut self,
        request: &V4Request<'_>,
        mac: &[u8],
        now: Time,
    ) -> Result<Option<Vec<u8>>> {
        let requested = request.option_ipv4(50);
        let server_id = request.option_ipv4(54);
        let ciaddr = request.ciaddr();
        let (lease, needs_reply) = if server_id.is_some_and(|ip| !ip.is_unspecified()) {
            if server_id != Some(self.config.server_ip) || !ciaddr.is_unspecified() {
                return Ok(None);
            }
            let Some(ip) = requested.filter(|ip| !ip.is_unspecified()) else {
                return Ok(None);
            };
            let (lease, mismatch) = self.leases.check_v4(mac, ip);
            let needs_reply = mismatch || lease.is_none();
            (lease, needs_reply)
        } else if let Some(ip) = requested.filter(|ip| !ip.is_unspecified()) {
            if !ciaddr.is_unspecified() {
                return Ok(None);
            }
            if !self.in_subnet(ip) {
                (None, true)
            } else {
                let (lease, mismatch) = self.leases.check_v4(mac, ip);
                (lease, mismatch)
            }
        } else {
            if ciaddr.is_unspecified() {
                return Ok(None);
            }
            let (lease, mismatch) = self.leases.check_v4(mac, ciaddr);
            (lease, mismatch)
        };

        let Some(lease) = lease else {
            return if needs_reply {
                Ok(Some(self.basic_reply(
                    request,
                    Ipv4Addr::UNSPECIFIED,
                    6,
                    false,
                )))
            } else {
                Ok(None)
            };
        };
        let std::net::IpAddr::V4(yiaddr) = lease.ip else {
            return Ok(None);
        };

        let mut options = self.base_options(5);
        let raw_hostname = request.option(12).unwrap_or_default();
        let hostname = normalize_hostname(raw_hostname);
        let previous = lease.hostname.clone();
        if !lease.is_static {
            let mut hostname = if hostname.is_empty() {
                generated_hostname(yiaddr)
            } else {
                hostname
            };
            if self.leases.hostname_in_use(&hostname, mac) {
                hostname = if previous.is_empty() {
                    generated_hostname(yiaddr)
                } else {
                    previous
                };
            }
            self.leases.commit_v4(
                mac,
                hostname.clone(),
                lease_expiry(now, self.config.lease_duration_seconds),
            );
            let parameter_request_list = request.option(55).unwrap_or_default();
            if !raw_hostname.is_empty() || parameter_request_list.contains(&12) {
                options.insert(12, hostname.into_bytes());
            }
        } else if !lease.hostname.is_empty() {
            options.insert(81, fqdn_option(&lease.hostname));
        }

        self.apply_options(request, &mut options);

        Ok(Some(request.reply(yiaddr, options)))
    }

    fn basic_reply(
        &self,
        request: &V4Request<'_>,
        yiaddr: Ipv4Addr,
        reply_type: u8,
        include_lease_time: bool,
    ) -> Vec<u8> {
        let mut options = self.base_options(reply_type);
        if !include_lease_time {
            options.remove(&51);
        }
        if reply_type == 2
            && let Some(client_id) = request.option(61)
        {
            options.insert(61, client_id.to_vec());
        }
        if reply_type != 6 {
            self.apply_options(request, &mut options);
        }

        request.reply(yiaddr, options)
    }

    fn apply_options(&self, request: &V4Request<'_>, options: &mut BTreeMap<u8, Vec<u8>>) {
        for code in request.option(55).unwrap_or_default() {
            if let Some(value) = self.implicit_option(*code) {
                options.insert(*code, value);
            }
        }
        for (&code, value) in &self.explicit_options {
            if let Some(value) = value {
                options.insert(code, value.clone());
            } else {
                options.remove(&code);
            }
        }
    }

    fn implicit_option(&self, code: u8) -> Option<Vec<u8>> {
        match code {
            1 => Some(self.config.subnet_mask.octets().to_vec()),
            3 => Some(self.config.gateway_ip.octets().to_vec()),
            6 => Some(self.config.server_ip.octets().to_vec()),
            19 | 20 | 27 | 29 | 30 | 34 | 36 => Some(vec![0]),
            22 => Some(576_u16.to_be_bytes().to_vec()),
            23 => Some(vec![64]),
            24 => Some(600_u32.to_be_bytes().to_vec()),
            25 => Some(vec![
                0, 68, 1, 40, 1, 252, 3, 238, 5, 212, 7, 210, 17, 0, 31, 230, 69, 250,
            ]),
            28 => Some(Ipv4Addr::BROADCAST.octets().to_vec()),
            31 => Some(vec![1]),
            32 => Some(Ipv4Addr::new(224, 0, 0, 2).octets().to_vec()),
            35 => Some(60_u32.to_be_bytes().to_vec()),
            37 => Some(60_u32.to_be_bytes().to_vec()),
            38 => Some(7_200_u32.to_be_bytes().to_vec()),
            39 => Some(vec![1]),
            _ => None,
        }
    }

    fn base_options(&self, reply_type: u8) -> BTreeMap<u8, Vec<u8>> {
        BTreeMap::from([
            (
                51,
                self.config.lease_duration_seconds.to_be_bytes().to_vec(),
            ),
            (53, vec![reply_type]),
            (54, self.config.server_ip.octets().to_vec()),
        ])
    }

    fn in_subnet(&self, address: Ipv4Addr) -> bool {
        let mask = u32::from(self.config.subnet_mask);
        let ones = mask.leading_ones();
        let contiguous = if ones == 0 {
            mask == 0
        } else {
            mask == u32::MAX << (32 - ones)
        };
        let prefix_mask = if contiguous && ones > 0 {
            u32::MAX << (32 - ones)
        } else {
            0
        };

        u32::from(address) & prefix_mask == u32::from(self.config.gateway_ip) & prefix_mask
    }
}

fn parse_legacy_option(text: &str) -> Option<(u8, Option<Vec<u8>>)> {
    let mut parts = text.trim().splitn(3, ' ');
    let code = parts.next()?.parse().ok()?;
    let kind = parts.next()?;
    if kind == "del" {
        return Some((code, None));
    }
    let value = parts.next()?;
    let data = match kind {
        "bool" => Some(match value {
            "1" | "t" | "T" | "TRUE" | "true" | "True" => vec![1],
            "0" | "f" | "F" | "FALSE" | "false" | "False" => vec![0],
            _ => return None,
        }),
        "hex" => Some(decode_hex(value)?),
        "ip" => Some(value.parse::<Ipv4Addr>().ok()?.octets().to_vec()),
        "ips" => {
            let mut ips = Vec::new();
            for ip in value.split(',') {
                ips.extend_from_slice(&ip.parse::<Ipv4Addr>().ok()?.octets());
            }
            Some(ips)
        }
        "text" => Some(value.as_bytes().to_vec()),
        "u8" => Some(vec![value.parse::<u8>().ok()?]),
        "u16" => Some(value.parse::<u16>().ok()?.to_be_bytes().to_vec()),
        "dur" => Some(parse_duration_seconds(value)?.to_be_bytes().to_vec()),
        _ => None,
    };

    Some((code, data))
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|digits| {
            let digits = std::str::from_utf8(digits).ok()?;
            u8::from_str_radix(digits, 16).ok()
        })
        .collect()
}

fn parse_duration_seconds(value: &str) -> Option<u32> {
    let duration = agh_base::duration::DayDuration::parse(value).ok()?.0;
    let seconds = duration.nanoseconds().checked_div(1_000_000_000)?;
    u32::try_from(seconds).ok()
}

fn lease_expiry(now: Time, seconds: u32) -> Time {
    let nanos = now
        .unix
        .wrapping_mul(1_000_000_000)
        .wrapping_add(i64::from(now.nanos))
        .wrapping_add(i64::from(seconds).wrapping_mul(1_000_000_000));

    Time::from_unix_nanos(nanos)
}

fn normalize_hostname(bytes: &[u8]) -> String {
    let input = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let mut parts = Vec::new();
    let mut part = String::new();
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            part.push(ch);
        } else if !part.is_empty() {
            parts.push(std::mem::take(&mut part));
        }
    }
    if !part.is_empty() {
        parts.push(part);
    }

    parts.join("-")
}

fn generated_hostname(ip: Ipv4Addr) -> String {
    ip.to_string().replace('.', "-")
}

fn fqdn_option(hostname: &str) -> Vec<u8> {
    let mut data = vec![0x03, 0xff, 0xff];
    data.extend_from_slice(hostname.as_bytes());
    data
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
            return Err(Error::InvalidPacket(
                "dhcpv4: truncated header or cookie".to_owned(),
            ));
        }
        if packet[DHCP_HEADER_LEN..DHCP_HEADER_LEN + 4] != DHCP_COOKIE {
            return Err(Error::InvalidPacket(
                "dhcpv4: invalid magic cookie".to_owned(),
            ));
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

    fn option_ipv4(&self, code: u8) -> Option<Ipv4Addr> {
        let [a, b, c, d] = self.option(code)? else {
            return None;
        };

        Some(Ipv4Addr::new(*a, *b, *c, *d))
    }

    fn ciaddr(&self) -> Ipv4Addr {
        Ipv4Addr::new(
            self.header[12],
            self.header[13],
            self.header[14],
            self.header[15],
        )
    }

    fn reply(&self, yiaddr: Ipv4Addr, options: BTreeMap<u8, Vec<u8>>) -> Vec<u8> {
        let mut reply = self.header.to_vec();
        reply[0] = 2;
        reply[8..10].fill(0);
        reply[12..16].fill(0);
        reply[16..20].copy_from_slice(&yiaddr.octets());
        reply[20..24].fill(0);
        let chaddr_len = usize::from(self.hlen).min(16);
        reply[28 + chaddr_len..44].fill(0);
        reply[44..DHCP_HEADER_LEN].fill(0);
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
