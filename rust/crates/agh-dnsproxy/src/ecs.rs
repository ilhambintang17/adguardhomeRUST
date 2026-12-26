//! EDNS Client Subnet handling and subnet-cache keys.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use agh_base::netip::{Addr, Prefix};
use agh_base::netutil::is_special_purpose;
use agh_dnsmsg::{Edns0, Msg, RData, Subnet};

pub(crate) fn from_message(msg: &Msg) -> Option<(Prefix, u8)> {
    let RData::Opt(options) = &msg.edns0()?.data else {
        return None;
    };
    options.iter().find_map(|option| {
        let Edns0::Subnet(subnet) = option else {
            return None;
        };
        let ip = Addr::from(subnet.address?);
        let address = match subnet.family {
            1 if ip.unmap().is_4() => ip.unmap(),
            2 if ip.is_6() => ip,
            _ => return None,
        };
        let prefix = Prefix::from_addr(address, i32::from(subnet.source_netmask));
        prefix
            .is_valid()
            .then_some((prefix.masked(), subnet.source_scope))
    })
}

pub(crate) fn prepare(msg: &mut Msg, peer: IpAddr) -> Option<Prefix> {
    if let Some((prefix, _)) = from_message(msg)
        && prefix.bits() != 0
    {
        return Some(prefix);
    }
    let addr = Addr::from(peer).unmap();
    if is_special_purpose(addr.clone()) {
        return None;
    }
    let (family, bits) = if addr.is_4() { (1, 24) } else { (2, 56) };
    let prefix = Prefix::from_addr(addr, bits).masked();
    let ip = prefix.addr();
    let address = ip.as_4().map_or_else(
        || IpAddr::V6(Ipv6Addr::from(ip.as_16())),
        |ip| IpAddr::V4(Ipv4Addr::from(ip)),
    );
    if msg.edns0().is_none() {
        msg.set_edns0(4096, false);
    }
    if let Some(opt) = msg.edns0_mut()
        && let RData::Opt(options) = &mut opt.data
    {
        options.push(Edns0::Subnet(Subnet {
            family,
            source_netmask: bits as u8,
            source_scope: 0,
            address: Some(address),
        }));
    }
    Some(prefix)
}

pub(crate) fn subnet_key(base: &[u8], prefix: Prefix) -> Vec<u8> {
    let addr = prefix.addr();
    let mut key = Vec::with_capacity(base.len() + 17);
    key.extend(&base[..5]);
    let bits = prefix.bits().max(0) as u8;
    key.push(bits);
    if bits != 0 {
        if let Some(ip) = addr.as_4() {
            key.extend(ip);
        } else {
            key.extend(addr.as_16());
        }
    }
    key.extend(&base[5..]);
    key
}

pub(crate) fn store_prefix(response: &Msg, request_prefix: Prefix) -> Option<Prefix> {
    if let Some((resp, scope)) = from_message(response) {
        if resp != request_prefix {
            return None;
        }
        return Some(Prefix::from_addr(resp.addr(), resp.bits().min(i32::from(scope))).masked());
    }
    Some(Prefix::from_addr(request_prefix.addr(), 0).masked())
}
