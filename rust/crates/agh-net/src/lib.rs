//! `internal/aghnet` and `internal/aghtls`.
//!
//! Not here: `CheckOtherDHCP` (it needs the DHCP packet codec of scope 6), and
//! `ParseBootstraps` and `UpstreamHTTPVersions` (they make upstreams of
//! `agh-dnsproxy`).

pub mod hosts;
pub mod iface;
pub mod ignore;
pub mod staticip;
pub mod tls;
mod util;

pub use util::{
    IpMut, IpMutFn, broadcast_from_prefix, can_bind_privileged_ports, check_port, gateway_ip,
    generate_hostname, is_addr_in_use, is_comment_or_empty, is_ipv6, normalize_domain,
    parse_addr_port, parse_subnet,
};
