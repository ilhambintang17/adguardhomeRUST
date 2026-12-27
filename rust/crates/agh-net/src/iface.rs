//! Network interfaces, as `net.Interfaces` of Go reports them.

use std::time::Duration;

use agh_base::Error;
use agh_base::netip::{Addr, Prefix};
use agh_os::log::{self, KEY_ERROR, Logger};
use nix::net::if_::InterfaceFlags;

/// An address of an interface, `net.Addr`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfAddr {
    /// `*net.IPNet`: an address with the length of its network.
    Net { ip: Addr, bits: i32 },
    /// `*net.IPAddr`.
    Ip(Addr),
    /// Any other kind of address.
    Other,
}

/// A network interface as the system reports it.
#[derive(Clone, Debug, Default)]
pub struct RawInterface {
    pub name: String,
    pub hardware_addr: Vec<u8>,
    /// The bits of `net.Flags`.
    pub flags: u32,
    pub mtu: i64,
    pub addrs: Vec<IfAddr>,
}

/// An interface for the web, `NetInterface`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetInterface {
    pub addresses: Vec<Addr>,
    pub subnets: Vec<Prefix>,
    pub name: String,
    pub hardware_addr: Vec<u8>,
    pub flags: u32,
    pub mtu: i64,
}

impl NetInterface {
    /// `NetInterfaceFrom`: addresses without the IPv4 link-local ones.
    pub fn from_raw(raw: &RawInterface) -> Result<Self, Error> {
        let mut iface = Self {
            name: raw.name.clone(),
            hardware_addr: raw.hardware_addr.clone(),
            flags: raw.flags,
            mtu: raw.mtu,
            ..Self::default()
        };
        for (i, addr) in raw.addrs.iter().enumerate() {
            let IfAddr::Net { ip, bits } = addr else {
                // The text is that of a nil pointer of the type.
                return Err(Error::msg(format!(
                    "populating at index {i}: bad type for interface net.Addr *net.IPNet(<nil>)"
                )));
            };
            let mut ip = ip.unmap();
            if ip.is_4() && ip.is_link_local_unicast() {
                continue;
            }
            if ip.is_link_local_unicast() {
                ip = ip.with_zone(&iface.name);
            }
            iface.subnets.push(Prefix::from_addr(ip.clone(), *bits));
            iface.addresses.push(ip);
        }

        Ok(iface)
    }

    /// `net.HardwareAddr.String`.
    pub fn hardware_addr_string(&self) -> String {
        let parts: Vec<_> = self
            .hardware_addr
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        parts.join(":")
    }

    /// The JSON of `MarshalJSON`.
    pub fn to_json(&self) -> Vec<u8> {
        let mut out = b"{\"hardware_address\":".to_vec();
        json_string(&mut out, &self.hardware_addr_string());
        out.extend_from_slice(b",\"flags\":");
        json_string(&mut out, &self.flags_string());
        if !self.addresses.is_empty() {
            out.extend_from_slice(b",\"ip_addresses\":[");
            for (i, addr) in self.addresses.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                json_string(&mut out, &addr.to_string());
            }
            out.push(b']');
        }
        out.extend_from_slice(b",\"name\":");
        json_string(&mut out, &self.name);
        out.extend_from_slice(format!(",\"mtu\":{}}}", self.mtu).as_bytes());
        out
    }

    /// `net.Flags.String`.
    pub fn flags_string(&self) -> String {
        const NAMES: [&str; 6] = [
            "up",
            "broadcast",
            "loopback",
            "pointtopoint",
            "multicast",
            "running",
        ];
        let set: Vec<_> = NAMES
            .iter()
            .enumerate()
            .filter(|(i, _)| self.flags & (1 << i) != 0)
            .map(|(_, &n)| n)
            .collect();
        if set.is_empty() {
            "0".to_owned()
        } else {
            set.join("|")
        }
    }
}

fn json_string(out: &mut Vec<u8>, s: &str) {
    // A string is always encodable.
    let _ = agh_json::append(out, s);
}

fn go_flags(flags: InterfaceFlags) -> u32 {
    [
        InterfaceFlags::IFF_UP,
        InterfaceFlags::IFF_BROADCAST,
        InterfaceFlags::IFF_LOOPBACK,
        InterfaceFlags::IFF_POINTOPOINT,
        InterfaceFlags::IFF_MULTICAST,
        InterfaceFlags::IFF_RUNNING,
    ]
    .iter()
    .enumerate()
    .filter(|&(_, &f)| flags.contains(f))
    .fold(0, |acc, (i, _)| acc | (1 << i))
}

/// `net.Interfaces`, with the addresses of each, in the order of their indexes.
pub fn interfaces() -> Result<Vec<RawInterface>, Error> {
    let entries = nix::ifaddrs::getifaddrs()
        .map_err(|e| Error::msg(format!("route ip+net: netlinkrib: {}", e.desc())))?;

    let mut all: Vec<RawInterface> = Vec::new();
    for entry in entries {
        let name = entry.interface_name;
        let i = match all.iter().position(|r| r.name == name) {
            Some(i) => i,
            None => {
                let mtu = std::fs::read_to_string(format!("/sys/class/net/{name}/mtu"))
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0);
                all.push(RawInterface {
                    name: name.clone(),
                    flags: go_flags(entry.flags),
                    mtu,
                    ..RawInterface::default()
                });
                all.len() - 1
            }
        };
        let Some(address) = entry.address else {
            continue;
        };
        if let Some(link) = address.as_link_addr() {
            if let Some(hw) = link.addr().filter(|hw| hw.iter().any(|&b| b != 0)) {
                all[i].hardware_addr = hw.to_vec();
            }

            continue;
        }

        let (ip, mask) = if let Some(v4) = address.as_sockaddr_in() {
            let mask = entry
                .netmask
                .and_then(|m| m.as_sockaddr_in().map(|m| u32::from(m.ip()).count_ones()));
            (Addr::from_4(v4.ip().octets()), mask)
        } else if let Some(v6) = address.as_sockaddr_in6() {
            let mask = entry
                .netmask
                .and_then(|m| m.as_sockaddr_in6().map(|m| u128::from(m.ip()).count_ones()));
            (Addr::from_16(v6.ip().octets()), mask)
        } else {
            continue;
        };
        all[i].addrs.push(IfAddr::Net {
            ip,
            bits: mask.and_then(|m| i32::try_from(m).ok()).unwrap_or(0),
        });
    }

    let index = |name: &str| nix::net::if_::if_nametoindex(name).unwrap_or(u32::MAX);
    all.sort_by_cached_key(|r| index(&r.name));

    Ok(all)
}

/// `GetValidNetInterfacesForWeb`: the interfaces with addresses.
pub fn valid_interfaces_for_web() -> Result<Vec<NetInterface>, Error> {
    valid_for_web(&interfaces().map_err(|e| e.context("getting interfaces"))?)
}

/// The interfaces of `all` with addresses.
pub fn valid_for_web(all: &[RawInterface]) -> Result<Vec<NetInterface>, Error> {
    if all.is_empty() {
        return Err(Error::msg("no legible interfaces"));
    }

    let mut out = Vec::new();
    for raw in all {
        let iface = NetInterface::from_raw(raw)?;
        if !iface.addresses.is_empty() {
            out.push(iface);
        }
    }

    Ok(out)
}

/// `InterfaceByIP`: the name of the interface with the address, or "".
pub fn interface_by_ip(ip: &Addr) -> String {
    valid_interfaces_for_web()
        .ok()
        .and_then(|all| all.into_iter().find(|i| i.addresses.contains(ip)))
        .map_or_else(String::new, |i| i.name)
}

/// `GetSubnet`: the first subnet of the interface, or the invalid prefix.
pub fn subnet(l: &Logger, iface: &str) -> Prefix {
    match valid_interfaces_for_web() {
        Ok(all) => all
            .into_iter()
            .find(|i| i.name == iface && !i.subnets.is_empty())
            .and_then(|i| i.subnets.first().copied())
            .unwrap_or_default(),
        Err(err) => {
            log::error!(l, "could not get network interfaces info", KEY_ERROR => %err);

            Prefix::default()
        }
    }
}

/// `CollectAllIfacesAddrs`: the addresses of all interfaces.
pub fn collect_all_addrs() -> Result<Vec<Addr>, Error> {
    let all = interfaces().map_err(|e| e.context("getting interfaces addresses"))?;

    addrs_of(all.iter().flat_map(|i| {
        i.addrs.iter().filter_map(|a| match a {
            IfAddr::Net { ip, bits } => Some(format!("{ip}/{bits}")),
            _ => None,
        })
    }))
}

/// The addresses of the texts of networks.
pub fn addrs_of(texts: impl IntoIterator<Item = String>) -> Result<Vec<Addr>, Error> {
    texts
        .into_iter()
        .map(|t| Prefix::parse(&t).map(Prefix::addr))
        .collect()
}

/// The source of the addresses of an interface, `NetIface`.
pub trait NetIface {
    fn addrs(&mut self) -> Result<Vec<IfAddr>, Error>;
}

/// The version of IP addresses.
pub const IPV4: i64 = 4;
pub const IPV6: i64 = 6;

/// `IfaceIPAddrs`: the addresses of one version.
pub fn iface_ip_addrs(iface: &mut dyn NetIface, version: i64) -> Result<Vec<Addr>, Error> {
    if version != IPV4 && version != IPV6 {
        return Err(Error::msg(format!("invalid ip version {version}")));
    }

    Ok(iface
        .addrs()?
        .into_iter()
        .filter_map(|a| match a {
            IfAddr::Net { ip, .. } | IfAddr::Ip(ip) => Some(ip),
            IfAddr::Other => None,
        })
        .filter_map(|ip| {
            let v4 = ip.is_4() || ip.is_4_in_6();
            match (version == IPV4, v4) {
                (true, true) => Some(ip.unmap()),
                (false, false) => Some(ip),
                _ => None,
            }
        })
        .collect())
}

/// `IfaceDNSIPAddrs`: the addresses to give to clients as DNS servers, none or
/// at least two.  It waits for an interface that has none yet.
pub async fn iface_dns_ip_addrs(
    l: &Logger,
    iface: &mut (dyn NetIface + Send),
    version: i64,
    max_attempts: u32,
    backoff: Duration,
) -> Result<Vec<Addr>, Error> {
    let mut addrs = Vec::new();
    let mut n = 1;
    while n <= max_attempts {
        addrs = iface_ip_addrs(iface, version).map_err(|e| e.context("getting ip addrs"))?;
        if !addrs.is_empty() {
            break;
        }
        log::debug!(l, "no ip addresses", "attempt" => n, "ipv" => version);
        tokio::time::sleep(backoff).await;
        n += 1;
    }

    match addrs.len() {
        0 => log::error!(
            l,
            "no ip addresses for iface",
            "attempts" => n.saturating_sub(1),
            "ipv" => version,
        ),
        1 => {
            log::debug!(l, "setting secondary dns ip to itself", "ipv" => version);
            addrs.extend(addrs.first().cloned());
        }
        _ => {}
    }

    Ok(addrs)
}
