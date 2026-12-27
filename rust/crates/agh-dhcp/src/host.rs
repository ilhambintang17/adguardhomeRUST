//! What the DHCP service needs from the machine.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::SystemTime;

use agh_json::Time;
use agh_json::location::Location;

use crate::{ConflictProbe, Dhcp};

/// A network interface as the DHCP service sees it.
#[derive(Clone, Debug, Default)]
pub struct Iface {
    pub name: String,
    pub index: u32,
    pub mtu: u32,
    pub mac: Vec<u8>,
    /// `net.Flags.String`, empty when no flag is set.
    pub flags: String,
    pub loopback: bool,
    pub broadcast: bool,
    pub v4: Vec<Ipv4Addr>,
    /// The mask of the first IPv4 address.
    pub v4_mask: Option<Ipv4Addr>,
    /// Including link-local addresses.
    pub v6: Vec<Ipv6Addr>,
}

/// A running listener. Dropping it closes the sockets and stops its thread.
pub trait Running: Send {}

/// The parameters of router advertisements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaParams {
    pub slaac_only: bool,
    pub source: Ipv6Addr,
    pub dns: Ipv6Addr,
    /// The first address of the DHCPv6 range; its /64 is advertised.
    pub prefix: Ipv6Addr,
}

/// How a check of the static address configuration failed.
#[derive(Clone, Debug)]
pub enum StaticIpError {
    /// Permission denied or no information: Go assumes a static address.
    Unknown(String),
    Other(String),
}

/// Access to interfaces and sockets, and to the system settings that belong to
/// other parts of the application.
pub trait Host: Send + Sync + 'static {
    fn now(&self) -> Time {
        Time::new(SystemTime::now(), &Location::local())
    }

    /// `net.Interfaces`.
    fn interfaces(&self) -> Result<Vec<Iface>, String>;

    /// `net.InterfaceByName`.
    fn interface(&self, name: &str) -> Result<Iface, String> {
        self.interfaces()?
            .into_iter()
            .find(|i| i.name == name)
            .ok_or_else(|| "route ip+net: no such network interface".to_owned())
    }

    fn listen_v4(
        &self,
        dhcp: Arc<Dhcp>,
        iface: &Iface,
        server_ip: Ipv4Addr,
        broadcast_ip: Ipv4Addr,
    ) -> Result<Box<dyn Running>, String>;

    fn listen_v6(&self, dhcp: Arc<Dhcp>, iface: &Iface) -> Result<Box<dyn Running>, String>;

    fn advertise(&self, iface: &Iface, params: RaParams) -> Result<Box<dyn Running>, String>;

    fn probe(&self, timeout_ms: u32) -> ConflictProbe;

    /// Reports whether other DHCPv4 and DHCPv6 servers answer on `iface`.
    fn check_other_dhcp(&self, iface: &str) -> (Result<bool, String>, Result<bool, String>);

    /// `aghnet.IfaceHasStaticIP`.
    fn has_static_ip(&self, iface: &str) -> Result<bool, StaticIpError>;

    /// `aghnet.IfaceSetStaticIP`, which changes the system configuration.
    fn set_static_ip(&self, iface: &str) -> Result<(), String>;

    /// `aghnet.GetSubnet` as text, `invalid Prefix` if unknown.
    fn subnet_text(&self, iface: &str) -> String;

    /// `aghnet.GatewayIP` of the interface.
    fn gateway_ip(&self, iface: &str) -> Option<Ipv4Addr>;

    fn log_error(&self, message: &str);
}
