use std::collections::HashSet;
use std::net::Ipv4Addr;

use agh_json::Time;

use crate::Lease;

/// The legacy DHCPv4 lease set and its allocation bitmap behavior.
pub(crate) struct LeaseTable {
    range_start: u32,
    range_end: u32,
    leases: Vec<Lease>,
    used_offsets: HashSet<u32>,
}

impl LeaseTable {
    pub(crate) fn new(range_start: Ipv4Addr, range_end: Ipv4Addr, leases: Vec<Lease>) -> Self {
        let range_start = u32::from(range_start);
        let range_end = u32::from(range_end);
        let mut table = Self {
            range_start,
            range_end,
            leases: Vec::new(),
            used_offsets: HashSet::new(),
        };
        for lease in leases {
            table.add_existing(lease);
        }

        table
    }

    fn add_existing(&mut self, lease: Lease) {
        let std::net::IpAddr::V4(ip) = lease.ip else {
            return;
        };
        let address = u32::from(ip);
        if !lease.is_static && !(self.range_start..=self.range_end).contains(&address) {
            return;
        }
        let offset = address.checked_sub(self.range_start).filter(|offset| {
            self.range_start
                .checked_add(*offset)
                .is_some_and(|candidate| candidate <= self.range_end)
        });
        self.used_offsets.insert(offset.unwrap_or(0));
        self.leases.push(lease);
    }

    pub(crate) fn find_mac(&self, mac: &[u8]) -> Option<&Lease> {
        self.leases.iter().find(|lease| lease.mac == mac)
    }

    pub(crate) fn check_v4(&self, mac: &[u8], ip: Ipv4Addr) -> (Option<Lease>, bool) {
        let Some(lease) = self.find_mac(mac) else {
            return (None, false);
        };
        if lease.ip == std::net::IpAddr::V4(ip) {
            (Some(lease.clone()), false)
        } else {
            (None, true)
        }
    }

    pub(crate) fn hostname_in_use(&self, hostname: &str, except_mac: &[u8]) -> bool {
        self.leases
            .iter()
            .any(|lease| lease.hostname == hostname && lease.mac != except_mac)
    }

    pub(crate) fn commit_v4(&mut self, mac: &[u8], hostname: String, expiry: Time) {
        if let Some(lease) = self.leases.iter_mut().find(|lease| lease.mac == mac) {
            lease.hostname = hostname;
            lease.expiry = expiry;
        }
    }

    pub(crate) fn remove_dynamic_v4(
        &mut self,
        mac: &[u8],
        ip: Ipv4Addr,
    ) -> crate::Result<Option<Lease>> {
        if !self
            .leases
            .iter()
            .any(|lease| lease.mac == mac && lease.ip == std::net::IpAddr::V4(ip))
        {
            return Ok(None);
        }

        let mut removed = None;
        let mut index = 0;
        while index < self.leases.len() {
            let lease = &self.leases[index];
            if lease.mac != mac && lease.ip != std::net::IpAddr::V4(ip) {
                index += 1;
                continue;
            }
            if lease.is_static {
                return Err(crate::Error::Validation(
                    "dhcpv4: static lease already exists".to_owned(),
                ));
            }
            let lease = self.leases.remove(index);
            if removed.is_none() {
                removed = Some(lease.clone());
            }
            if let std::net::IpAddr::V4(address) = lease.ip
                && let Some(offset) = u32::from(address).checked_sub(self.range_start)
                && self
                    .range_start
                    .checked_add(offset)
                    .is_some_and(|candidate| candidate <= self.range_end)
            {
                self.used_offsets.remove(&offset);
            }
        }

        if let Some(old) = &removed {
            for lease in &mut self.leases {
                if !lease.is_static && lease.hostname == old.hostname {
                    lease.hostname.clear();
                }
            }
        }

        Ok(removed)
    }

    /// Reserves the first available address, reusing an expired lease only when
    /// all offsets are occupied.  A reservation has a zero expiry until ACK.
    pub(crate) fn allocate_v4(&mut self, mac: Vec<u8>, now: Time) -> Option<Ipv4Addr> {
        let span = self.range_end.checked_sub(self.range_start)?;
        for offset in 0..=span {
            if self.used_offsets.contains(&offset) {
                continue;
            }
            let address = self.range_start.checked_add(offset)?;
            self.used_offsets.insert(offset);
            self.leases.push(Lease {
                ip: std::net::IpAddr::V4(Ipv4Addr::from(address)),
                expiry: Time::default(),
                hostname: String::new(),
                mac,
                is_static: false,
            });

            return Some(Ipv4Addr::from(address));
        }

        let expired = self
            .leases
            .iter_mut()
            .find(|lease| !lease.is_static && time_before(lease.expiry, now))?;
        let std::net::IpAddr::V4(address) = expired.ip else {
            return None;
        };
        expired.mac = mac;

        Some(address)
    }
}

fn time_before(a: Time, b: Time) -> bool {
    (a.unix, a.nanos) < (b.unix, b.nanos)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use agh_json::Time;

    use super::LeaseTable;
    use crate::Lease;

    fn lease(ip: Ipv4Addr, is_static: bool, expiry_unix: i64) -> Lease {
        Lease {
            ip: IpAddr::V4(ip),
            expiry: Time {
                unix: expiry_unix,
                nanos: 0,
                offset: 0,
            },
            hostname: String::new(),
            mac: vec![2, 0, 0, 0, 0, ip.octets()[3]],
            is_static,
        }
    }

    #[test]
    fn static_lease_outside_pool_reserves_range_start_like_go() {
        let mut table = LeaseTable::new(
            Ipv4Addr::new(192, 0, 2, 100),
            Ipv4Addr::new(192, 0, 2, 102),
            vec![lease(Ipv4Addr::new(192, 0, 2, 10), true, 0)],
        );

        assert_eq!(
            table.allocate_v4(vec![2, 0, 0, 0, 0, 9], Time::from_unix_nanos(0)),
            Some(Ipv4Addr::new(192, 0, 2, 101)),
        );
    }

    #[test]
    fn expired_lease_is_reused_only_after_the_pool_is_full() {
        let mut table = LeaseTable::new(
            Ipv4Addr::new(192, 0, 2, 100),
            Ipv4Addr::new(192, 0, 2, 101),
            vec![
                lease(Ipv4Addr::new(192, 0, 2, 100), false, 50),
                lease(Ipv4Addr::new(192, 0, 2, 101), false, 500),
            ],
        );

        assert_eq!(
            table.allocate_v4(
                vec![2, 0, 0, 0, 0, 9],
                Time::from_unix_nanos(100_000_000_000)
            ),
            Some(Ipv4Addr::new(192, 0, 2, 100)),
        );
    }
}
