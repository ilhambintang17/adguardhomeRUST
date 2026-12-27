use std::net::{IpAddr, Ipv6Addr};

use agh_json::Time;

use crate::{Error, Lease, Result};

const DHCPV6_SOLICIT: u8 = 1;
const DHCPV6_ADVERTISE: u8 = 2;
const DHCPV6_REQUEST: u8 = 3;
const DHCPV6_CONFIRM: u8 = 4;
const DHCPV6_RENEW: u8 = 5;
const DHCPV6_REBIND: u8 = 6;
const DHCPV6_REPLY: u8 = 7;
const DHCPV6_INFORMATION_REQUEST: u8 = 11;
const DHCPV6_RELEASE: u8 = 8;
const DHCPV6_DECLINE: u8 = 9;
const DHCPV6_RAPID_COMMIT: u16 = 14;
const DHCPV6_CLIENT_ID: u16 = 1;
const DHCPV6_SERVER_ID: u16 = 2;
const DHCPV6_IA_NA: u16 = 3;
const DHCPV6_IA_TA: u16 = 4;
const DHCPV6_IA_ADDRESS: u16 = 5;
const DHCPV6_ORO: u16 = 6;
const DHCPV6_PREFERENCE: u16 = 7;
const DHCPV6_ELAPSED_TIME: u16 = 8;
const DHCPV6_STATUS_CODE: u16 = 13;
const DHCPV6_DNS_SERVERS: u16 = 23;
const DHCPV6_IA_PD: u16 = 25;
const DHCPV6_IA_PREFIX: u16 = 26;
const DHCPV6_FQDN: u16 = 39;

/// DHCPv6 configuration for the legacy packet handler.
#[derive(Clone, Debug)]
pub struct LegacyV6Config {
    pub range_start: Ipv6Addr,
    pub lease_duration_seconds: u32,
    pub server_id: Vec<u8>,
    pub dns_server: Ipv6Addr,
}

/// In-memory DHCPv6 handler for parity tests and the application adapter.
pub struct LegacyV6Server {
    config: LegacyV6Config,
    leases: Vec<Lease>,
    used: [bool; 256],
}

impl LegacyV6Server {
    /// Creates a handler and reconstructs its address bitmap from persisted rows.
    pub fn new(config: LegacyV6Config, leases: Vec<Lease>) -> Result<Self> {
        if config.server_id.is_empty() {
            return Err(Error::Validation("dhcpv6: empty server id".to_owned()));
        }
        let mut used = [false; 256];
        for lease in &leases {
            if let IpAddr::V6(ip) = lease.ip {
                used[usize::from(ip.octets()[15])] = true;
            }
        }

        Ok(Self {
            config,
            leases,
            used,
        })
    }

    /// Handles one DHCPv6 datagram and returns its DHCP payload, if any.
    pub fn handle_packet(&mut self, packet: &[u8], now: Time) -> Result<Option<Vec<u8>>> {
        let Some(request) = V6Request::parse(packet)? else {
            return Ok(None);
        };
        let Some(client_id) = request.option(DHCPV6_CLIENT_ID) else {
            return Ok(None);
        };
        if !server_id_is_valid(&request, &self.config.server_id) {
            return Ok(None);
        }

        let rapid_commit = request.option(DHCPV6_RAPID_COMMIT).is_some();
        let response_type = match request.message_type {
            DHCPV6_SOLICIT if rapid_commit => DHCPV6_REPLY,
            DHCPV6_SOLICIT => DHCPV6_ADVERTISE,
            DHCPV6_REQUEST | DHCPV6_CONFIRM | DHCPV6_RENEW | DHCPV6_REBIND | DHCPV6_RELEASE => {
                DHCPV6_REPLY
            }
            DHCPV6_INFORMATION_REQUEST => DHCPV6_REPLY,
            _ => return Ok(None),
        };

        let lease = match client_mac(client_id) {
            Some(mac) => match self.find_lease(&mac) {
                Some(index) => Some(index),
                None if request.message_type == DHCPV6_SOLICIT => self.allocate_v6(mac, now),
                None => None,
            },
            None => None,
        };

        let mut response = Vec::with_capacity(128);
        response.push(response_type);
        response.extend_from_slice(&request.transaction_id);
        push_v6_option(&mut response, DHCPV6_CLIENT_ID, client_id)?;
        if request.message_type == DHCPV6_SOLICIT && rapid_commit {
            push_v6_option(&mut response, DHCPV6_RAPID_COMMIT, &[])?;
        }
        push_v6_option(&mut response, DHCPV6_SERVER_ID, &self.config.server_id)?;

        if let Some(index) = lease
            && matches!(
                request.message_type,
                DHCPV6_SOLICIT | DHCPV6_REQUEST | DHCPV6_CONFIRM | DHCPV6_RENEW | DHCPV6_REBIND
            )
            && (request.message_type == DHCPV6_SOLICIT || self.ia_address_matches(&request, index))
        {
            let lease_ip = match self.leases[index].ip {
                IpAddr::V6(ip) => ip,
                IpAddr::V4(_) => return Ok(None),
            };
            let lease_seconds = if self.config.lease_duration_seconds == 0 {
                86_400
            } else {
                self.config.lease_duration_seconds
            };
            if matches!(
                request.message_type,
                DHCPV6_REQUEST | DHCPV6_RENEW | DHCPV6_REBIND
            ) && !self.leases[index].is_static
            {
                self.leases[index].expiry = lease_expiry(now, lease_seconds);
            }
            let lifetime = if request.message_type == DHCPV6_CONFIRM {
                confirm_lifetime(self.leases[index].expiry, now)
            } else {
                lease_seconds
            };
            let mut ia_na = Vec::with_capacity(40);
            let iaid = request
                .option(DHCPV6_IA_NA)
                .and_then(|data| data.get(..4))
                .unwrap_or(b"ADGH");
            ia_na.extend_from_slice(iaid);
            ia_na.extend_from_slice(&(lifetime / 2).to_be_bytes());
            ia_na.extend_from_slice(&((lifetime as f32 / 1.5) as u32).to_be_bytes());
            let mut ia_address = Vec::with_capacity(24);
            ia_address.extend_from_slice(&lease_ip.octets());
            ia_address.extend_from_slice(&lifetime.to_be_bytes());
            ia_address.extend_from_slice(&lifetime.to_be_bytes());
            append_v6_option(&mut ia_na, DHCPV6_IA_ADDRESS, &ia_address)?;
            push_v6_option(&mut response, DHCPV6_IA_NA, &ia_na)?;

            if requested_v6_option(&request, DHCPV6_DNS_SERVERS) {
                push_v6_option(
                    &mut response,
                    DHCPV6_DNS_SERVERS,
                    &self.config.dns_server.octets(),
                )?;
            }
            if let Some(fqdn) = request.option(DHCPV6_FQDN) {
                push_v6_option(&mut response, DHCPV6_FQDN, fqdn)?;
            }
            push_v6_option(
                &mut response,
                DHCPV6_STATUS_CODE,
                &[0, 0, b's', b'u', b'c', b'c', b'e', b's', b's'],
            )?;
        }

        Ok(Some(response))
    }

    fn find_lease(&self, mac: &[u8]) -> Option<usize> {
        self.leases.iter().position(|lease| lease.mac == mac)
    }

    fn ia_address_matches(&self, request: &V6Request<'_>, index: usize) -> bool {
        let Some(ia_na) = request.option(DHCPV6_IA_NA) else {
            return false;
        };
        let IpAddr::V6(lease_ip) = self.leases[index].ip else {
            return false;
        };
        let mut cursor = 12;
        while cursor < ia_na.len() {
            let Some(header) = ia_na.get(cursor..cursor + 4) else {
                return false;
            };
            let code = u16::from_be_bytes([header[0], header[1]]);
            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
            cursor += 4;
            let Some(value) = ia_na.get(cursor..cursor + length) else {
                return false;
            };
            if code == DHCPV6_IA_ADDRESS && value.len() >= 16 {
                let Ok(octets) = <[u8; 16]>::try_from(&value[..16]) else {
                    return false;
                };
                return Ipv6Addr::from(octets) == lease_ip;
            }
            cursor += length;
        }

        false
    }

    fn allocate_v6(&mut self, mac: Vec<u8>, now: Time) -> Option<usize> {
        let start = self.config.range_start.octets()[15];
        if let Some(last) = (start..=u8::MAX).find(|last| !self.used[usize::from(*last)]) {
            let mut octets = self.config.range_start.octets();
            octets[15] = last;
            self.used[usize::from(last)] = true;
            self.leases.push(Lease {
                ip: IpAddr::V6(Ipv6Addr::from(octets)),
                expiry: Time::default(),
                hostname: String::new(),
                mac,
                is_static: false,
            });
            return Some(self.leases.len() - 1);
        }

        let index = self
            .leases
            .iter()
            .position(|lease| !lease.is_static && lease.expiry.unix <= now.unix)?;
        self.leases[index].mac = mac;
        Some(index)
    }
}

struct V6Request<'a> {
    message_type: u8,
    transaction_id: [u8; 3],
    options: Vec<(u16, &'a [u8])>,
}

impl<'a> V6Request<'a> {
    fn parse(packet: &'a [u8]) -> Result<Option<Self>> {
        let Some(header) = packet.get(..4) else {
            return Err(Error::InvalidPacket(
                "dhcpv6: truncated message header".to_owned(),
            ));
        };
        let mut options = Vec::new();
        let mut nested_options = Vec::new();
        let mut cursor = 4;
        while cursor < packet.len() {
            let Some(header) = packet.get(cursor..cursor + 4) else {
                return Err(Error::InvalidPacket(
                    "dhcpv6: truncated option header".to_owned(),
                ));
            };
            let code = u16::from_be_bytes([header[0], header[1]]);
            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
            cursor += 4;
            let Some(value) = packet.get(cursor..cursor + length) else {
                return Err(Error::InvalidPacket(
                    "dhcpv6: truncated option value".to_owned(),
                ));
            };
            validate_v6_option(code, value, &mut nested_options)?;
            options.push((code, value));
            cursor += length;
        }
        validate_nested_v6_options(nested_options)?;

        Ok(Some(Self {
            message_type: header[0],
            transaction_id: [header[1], header[2], header[3]],
            options,
        }))
    }

    fn option(&self, code: u16) -> Option<&'a [u8]> {
        self.options
            .iter()
            .find_map(|(found, value)| (*found == code).then_some(*value))
    }
}

fn validate_v6_option<'a>(
    code: u16,
    data: &'a [u8],
    nested_options: &mut Vec<&'a [u8]>,
) -> Result<()> {
    let fixed_fields = match code {
        DHCPV6_CLIENT_ID | DHCPV6_SERVER_ID => {
            validate_duid(data)?;
            return Ok(());
        }
        DHCPV6_IA_NA => Some((12, "IA_NA")),
        DHCPV6_IA_PD => Some((12, "IA_PD")),
        DHCPV6_IA_TA => Some((4, "IA_TA")),
        DHCPV6_IA_ADDRESS => Some((24, "IA Address")),
        DHCPV6_IA_PREFIX => Some((25, "IA Prefix")),
        DHCPV6_ORO if !data.len().is_multiple_of(2) => {
            return Err(Error::InvalidPacket(
                "dhcpv6: odd option request length".to_owned(),
            ));
        }
        DHCPV6_PREFERENCE if data.len() != 1 => {
            return Err(Error::InvalidPacket(
                "dhcpv6: invalid preference option length".to_owned(),
            ));
        }
        DHCPV6_ELAPSED_TIME if data.len() != 2 => {
            return Err(Error::InvalidPacket(
                "dhcpv6: invalid elapsed-time option length".to_owned(),
            ));
        }
        DHCPV6_STATUS_CODE if data.len() < 2 => {
            return Err(Error::InvalidPacket(
                "dhcpv6: truncated status-code option".to_owned(),
            ));
        }
        DHCPV6_DNS_SERVERS if !data.len().is_multiple_of(16) => {
            return Err(Error::InvalidPacket(
                "dhcpv6: invalid DNS-server option length".to_owned(),
            ));
        }
        _ => None,
    };

    if let Some((minimum, name)) = fixed_fields {
        if data.len() < minimum {
            return Err(Error::InvalidPacket(format!(
                "dhcpv6: truncated {name} fixed fields"
            )));
        }
        nested_options.push(&data[minimum..]);
    }

    Ok(())
}

fn validate_nested_v6_options(mut streams: Vec<&[u8]>) -> Result<()> {
    while let Some(data) = streams.pop() {
        let mut cursor = 0;
        while cursor < data.len() {
            let Some(header) = data.get(cursor..cursor + 4) else {
                return Err(Error::InvalidPacket(
                    "dhcpv6: truncated nested option header".to_owned(),
                ));
            };
            let code = u16::from_be_bytes([header[0], header[1]]);
            let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
            cursor += 4;
            let Some(value) = data.get(cursor..cursor + length) else {
                return Err(Error::InvalidPacket(
                    "dhcpv6: truncated nested option value".to_owned(),
                ));
            };
            validate_v6_option(code, value, &mut streams)?;
            cursor += length;
        }
    }

    Ok(())
}

fn validate_duid(data: &[u8]) -> Result<()> {
    let Some(kind) = data.get(..2) else {
        return Err(Error::InvalidPacket(
            "dhcpv6: truncated DUID type".to_owned(),
        ));
    };
    let kind = u16::from_be_bytes([kind[0], kind[1]]);
    let valid = match kind {
        1 => data.len() >= 8,
        2 => data.len() >= 6,
        3 => data.len() >= 4,
        4 => data.len() == 18,
        _ => true,
    };
    if !valid {
        return Err(Error::InvalidPacket(format!(
            "dhcpv6: invalid DUID-{kind} length {}",
            data.len()
        )));
    }

    Ok(())
}

fn push_v6_option(out: &mut Vec<u8>, code: u16, data: &[u8]) -> Result<()> {
    append_v6_option(out, code, data)
}

fn append_v6_option(out: &mut Vec<u8>, code: u16, data: &[u8]) -> Result<()> {
    let length = u16::try_from(data.len())
        .map_err(|_| Error::InvalidPacket("dhcpv6: option value too long".to_owned()))?;
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn client_mac(duid: &[u8]) -> Option<Vec<u8>> {
    let kind = u16::from_be_bytes([*duid.first()?, *duid.get(1)?]);
    let address_offset = match kind {
        1 => 8,
        3 => 4,
        _ => return None,
    };
    Some(duid.get(address_offset..)?.to_vec())
}

fn server_id_is_valid(request: &V6Request<'_>, server_id: &[u8]) -> bool {
    match request.message_type {
        DHCPV6_SOLICIT | DHCPV6_CONFIRM | DHCPV6_REBIND => {
            request.option(DHCPV6_SERVER_ID).is_none()
        }
        DHCPV6_REQUEST | DHCPV6_RENEW | DHCPV6_RELEASE | DHCPV6_DECLINE => {
            request.option(DHCPV6_SERVER_ID) == Some(server_id)
        }
        _ => true,
    }
}

fn requested_v6_option(request: &V6Request<'_>, code: u16) -> bool {
    request.option(DHCPV6_ORO).is_some_and(|requested| {
        requested
            .chunks_exact(2)
            .any(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]) == code)
    })
}

fn lease_expiry(now: Time, seconds: u32) -> Time {
    let nanos = now
        .unix
        .wrapping_mul(1_000_000_000)
        .wrapping_add(i64::from(now.nanos))
        .wrapping_add(i64::from(seconds).wrapping_mul(1_000_000_000));

    Time::from_unix_nanos(nanos)
}

fn confirm_lifetime(expiry: Time, now: Time) -> u32 {
    const NANOS_PER_SECOND: i128 = 1_000_000_000;
    const HALF_SECOND: i128 = NANOS_PER_SECOND / 2;
    let time_nanos = |time: Time| i128::from(time.unix) * NANOS_PER_SECOND + i128::from(time.nanos);
    let duration =
        (time_nanos(expiry) - time_nanos(now)).clamp(i128::from(i64::MIN), i128::from(i64::MAX));
    let rounded_seconds = if duration < 0 {
        (duration - HALF_SECOND) / NANOS_PER_SECOND
    } else {
        (duration + HALF_SECOND) / NANOS_PER_SECOND
    };
    let rounded_duration =
        (rounded_seconds * NANOS_PER_SECOND).clamp(i128::from(i64::MIN), i128::from(i64::MAX));

    (rounded_duration / NANOS_PER_SECOND) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn option(packet: &mut Vec<u8>, code: u16, value: &[u8]) {
        packet.extend_from_slice(&code.to_be_bytes());
        packet.extend_from_slice(&(value.len() as u16).to_be_bytes());
        packet.extend_from_slice(value);
    }

    fn renew_packet(mac: [u8; 6], server_id: &[u8], ip: Ipv6Addr) -> Vec<u8> {
        let mut packet = vec![DHCPV6_RENEW, 0, 0, 1];
        let mut client_id = vec![0, 1, 0, 1, 0, 0, 0, 0];
        client_id.extend_from_slice(&mac);
        option(&mut packet, DHCPV6_CLIENT_ID, &client_id);
        option(&mut packet, DHCPV6_SERVER_ID, server_id);

        let mut ia_na = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut ia_address = ip.octets().to_vec();
        ia_address.extend_from_slice(&[0; 8]);
        option(&mut ia_na, DHCPV6_IA_ADDRESS, &ia_address);
        option(&mut packet, DHCPV6_IA_NA, &ia_na);

        packet
    }

    #[test]
    fn renewal_extends_dynamic_expiry_and_preserves_static_expiry() {
        let now = Time::from_unix_nanos(946_684_800_000_000_000);
        let server_id = vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff];
        let dynamic_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100);
        let static_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 5);
        let config = LegacyV6Config {
            range_start: dynamic_ip,
            lease_duration_seconds: 86_400,
            server_id: server_id.clone(),
            dns_server: Ipv6Addr::LOCALHOST,
        };
        let mut server = LegacyV6Server::new(
            config,
            vec![
                Lease {
                    ip: IpAddr::V6(dynamic_ip),
                    expiry: Time::from_unix_nanos(946_684_799_000_000_000),
                    hostname: "dynamic".to_owned(),
                    mac: vec![2, 0, 0, 0, 0, 1],
                    is_static: false,
                },
                Lease {
                    ip: IpAddr::V6(static_ip),
                    expiry: Time::default(),
                    hostname: "static".to_owned(),
                    mac: vec![2, 0, 0, 0, 0, 2],
                    is_static: true,
                },
            ],
        )
        .expect("valid DHCPv6 config");

        assert!(
            server
                .handle_packet(
                    &renew_packet([2, 0, 0, 0, 0, 1], &server_id, dynamic_ip),
                    now
                )
                .expect("dynamic renewal parses")
                .is_some()
        );
        assert!(
            server
                .handle_packet(
                    &renew_packet([2, 0, 0, 0, 0, 2], &server_id, static_ip),
                    now
                )
                .expect("static renewal parses")
                .is_some()
        );

        assert_eq!(
            server.leases[0].expiry,
            Time::from_unix_nanos(946_771_200_000_000_000)
        );
        assert_eq!(server.leases[1].expiry, Time::default());
    }
}
