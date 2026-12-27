use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{Error, Result};

/// The legacy DHCPv4 configuration fields checked when the server is created.
#[derive(Clone, Debug, Default)]
pub struct V4ServerConf {
    pub gateway_ip: Option<IpAddr>,
    pub subnet_mask: Option<IpAddr>,
    pub range_start: Option<IpAddr>,
    pub range_end: Option<IpAddr>,
}

/// Validates the legacy DHCPv4 server configuration.
pub fn validate_legacy_v4(config: Option<&V4ServerConf>) -> Result<()> {
    let Some(config) = config else {
        return Err(Error::Validation("dhcpv4: nil config".to_owned()));
    };
    let gateway = ensure_ipv4(config.gateway_ip)?;
    let mask_addr = ensure_ipv4(config.subnet_mask)?;
    let start = ensure_ipv4(config.range_start)?;
    let end = ensure_ipv4(config.range_end)?;

    let mask = u32::from(mask_addr);
    let ones = mask.leading_ones();
    let contiguous = if ones == 0 {
        mask == 0
    } else {
        mask == u32::MAX << (32 - ones)
    };
    // Go's net.IPMask.Size returns (0, 0) for a non-contiguous mask.
    let prefix_bits = if contiguous { ones } else { 0 };
    let subnet_mask = if prefix_bits == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_bits)
    };
    let subnet = u32::from(gateway) & subnet_mask;

    let start_num = u32::from(start);
    let end_num = u32::from(end);
    if start_num >= end_num {
        return Err(validation(
            "invalid ip range: start is greater than or equal to end",
        ));
    }

    if (start_num..=end_num).contains(&u32::from(gateway)) {
        return Err(validation(format!(
            "gateway ip {gateway} in the ip range: {}-{}",
            addr_text(config.range_start),
            addr_text(config.range_end)
        )));
    }

    if start_num & subnet_mask != subnet {
        return Err(validation(format!(
            "range start {} is outside network {}/{}",
            addr_text(config.range_start),
            gateway,
            prefix_bits
        )));
    }
    if end_num & subnet_mask != subnet {
        return Err(validation(format!(
            "range end {} is outside network {}/{}",
            addr_text(config.range_end),
            gateway,
            prefix_bits
        )));
    }

    Ok(())
}

fn ensure_ipv4(addr: Option<IpAddr>) -> Result<Ipv4Addr> {
    match addr {
        Some(IpAddr::V4(ip)) => Ok(ip),
        Some(IpAddr::V6(ip)) => unmap_ipv4(ip)
            .ok_or_else(|| validation(format!("{} is not an IPv4", quote(&ip.to_string())))),
        None => Err(validation(format!(
            "{} is not an IPv4",
            quote("invalid IP")
        ))),
    }
}

fn unmap_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let bytes = ip.octets();
    if bytes[..10] == [0; 10] && bytes[10..12] == [0xff, 0xff] {
        Some(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]))
    } else {
        None
    }
}

fn addr_text(addr: Option<IpAddr>) -> String {
    addr.map_or_else(|| "invalid IP".to_owned(), |ip| ip.to_string())
}

fn validation(message: impl Into<String>) -> Error {
    Error::Validation(format!("dhcpv4: {}", message.into()))
}

fn quote(text: &str) -> String {
    format!("\"{text}\"")
}
