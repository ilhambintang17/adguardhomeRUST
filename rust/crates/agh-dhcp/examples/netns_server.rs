//! Runs the DHCP service on one interface for the namespace comparison in
//! `rust/oracle/dhcp/netns`. Only run it inside a private network namespace.

use std::io::BufRead as _;
use std::net::Ipv4Addr;
use std::sync::Arc;

use agh_base::netip::Addr;
use agh_dhcp::{
    Dhcp, DhcpSettings, Host, LinuxHost, StaticIpError, SystemNet, V4Settings, V6Settings,
};

/// The namespace has no system configuration to read or change.
struct Namespace;

impl SystemNet for Namespace {
    fn has_static_ip(&self, _: &str) -> Result<bool, StaticIpError> {
        Ok(true)
    }

    fn set_static_ip(&self, _: &str) -> Result<(), String> {
        Err("not available".to_owned())
    }

    fn gateway_ip(&self, _: &str) -> Option<Ipv4Addr> {
        None
    }

    fn log_error(&self, message: &str) {
        eprintln!("{message}");
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let iface = std::env::var("AGH_NETNS_IFACE")?;
    let host = LinuxHost::new(Namespace);
    if std::env::var("AGH_NETNS_MODE").is_ok_and(|m| m == "check") {
        let (v4, v6) = host.check_other_dhcp(&iface);
        let text = |r: &Result<bool, String>| match r {
            Ok(found) => (found.to_string(), "<nil>".to_owned()),
            Err(err) => ("false".to_owned(), err.clone()),
        };
        let (ok4, err4) = text(&v4);
        let (ok6, err6) = text(&v6);
        println!("check v4={ok4} err4={err4} v6={ok6} err6={err6}");
        return Ok(());
    }

    let icmp = std::env::var("AGH_NETNS_ICMP").map_or(Ok(0), |v| v.parse())?;
    let dhcp = Dhcp::new(
        DhcpSettings {
            enabled: true,
            interface_name: iface,
            local_domain_name: "lan".to_owned(),
            data_dir: std::env::var("AGH_NETNS_DATA")?.into(),
            v4: V4Settings {
                gateway_ip: Addr::parse("192.0.2.1")?,
                subnet_mask: Addr::parse("255.255.255.0")?,
                range_start: Addr::parse("192.0.2.100")?,
                range_end: Addr::parse("192.0.2.110")?,
                lease_duration: 3600,
                icmp_timeout: icmp,
                options: Vec::new(),
            },
            v6: V6Settings {
                range_start: Addr::parse("2001:db8::100")?,
                lease_duration: 3600,
                ra_slaac_only: false,
                ra_allow_slaac: true,
            },
        },
        Arc::new(host),
    )?;
    dhcp.start()?;
    println!("ready");
    std::io::stdin().lock().read_line(&mut String::new())?;
    dhcp.stop();

    Ok(())
}
