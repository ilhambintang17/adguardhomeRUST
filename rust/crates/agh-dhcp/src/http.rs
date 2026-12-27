//! The `/control/dhcp/*` routes of `internal/dhcpd/http_unix.go`.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use agh_base::netip::Addr;
use agh_base::netutil::{Mac, format_mac};
use agh_json::{Decode, Decoder, Encode, GoSlice, NullBool, json_struct};

use crate::database::rfc3339;
use crate::host::StaticIpError;
use crate::server::{V4Settings, V6Settings, is_ipv6, new_v4, new_v6};
use crate::{Dhcp, Lease};

const DAY: u32 = 86_400;
const ICMP_TIMEOUT: u32 = 1_000;

/// The answer to a request. An error is plain text; a success with a body is
/// JSON.
#[derive(Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub json: bool,
    pub body: Vec<u8>,
}

#[derive(Default)]
struct V4Json {
    gateway_ip: Addr,
    range_start: Addr,
    range_end: Addr,
    subnet_mask: Addr,
    lease_duration: u32,
}

#[derive(Default)]
struct V6Json {
    range_start: Addr,
    lease_duration: u32,
}

#[derive(Default)]
struct StaticJson {
    mac: String,
    ip: Addr,
    hostname: String,
}

#[derive(Default)]
struct DynamicJson {
    mac: String,
    ip: Addr,
    hostname: String,
    expires: String,
}

#[derive(Default)]
struct StatusJson {
    interface_name: String,
    v4: V4Json,
    v6: V6Json,
    leases: GoSlice<DynamicJson>,
    static_leases: GoSlice<StaticJson>,
    enabled: bool,
}

#[derive(Default)]
struct SetConfigJson {
    v4: Option<V4Json>,
    v6: Option<V6Json>,
    interface_name: String,
    enabled: NullBool,
}

#[derive(Default)]
struct FindJson {
    interface: String,
}

#[derive(Default)]
struct InterfaceJson {
    name: String,
    hardware_address: String,
    flags: String,
    gateway_ip: Addr,
    ipv4_addresses: GoSlice<Addr>,
    ipv6_addresses: GoSlice<Addr>,
}

#[derive(Default)]
struct OtherJson {
    found: String,
    error: String,
}

#[derive(Default)]
struct StaticIpJson {
    status: String,
    ip: String,
    error: String,
}

#[derive(Default)]
struct SearchV4Json {
    other_server: OtherJson,
    static_ip: StaticIpJson,
}

#[derive(Default)]
struct SearchV6Json {
    other_server: OtherJson,
}

#[derive(Default)]
struct SearchJson {
    v4: SearchV4Json,
    v6: SearchV6Json,
}

json_struct! { decode encode V4Json = "dhcpd"."v4ServerConfJSON" {
    gateway_ip: "gateway_ip",
    range_start: "range_start",
    range_end: "range_end",
    subnet_mask: "subnet_mask",
    lease_duration: "lease_duration",
} }
json_struct! { decode encode V6Json = "dhcpd"."v6ServerConfJSON" {
    range_start: "range_start",
    lease_duration: "lease_duration",
} }
json_struct! { decode encode StaticJson = "dhcpd"."leaseStatic" {
    mac: "mac",
    ip: "ip",
    hostname: "hostname",
} }
json_struct! { encode DynamicJson = "dhcpd"."leaseDynamic" {
    mac: "mac",
    ip: "ip",
    hostname: "hostname",
    expires: "expires",
} }
json_struct! { encode StatusJson = "dhcpd"."dhcpStatusResponse" {
    interface_name: "interface_name",
    v4: "v4",
    v6: "v6",
    leases: "leases",
    static_leases: "static_leases",
    enabled: "enabled",
} }
json_struct! { decode SetConfigJson = "dhcpd"."dhcpServerConfigJSON" {
    v4: "v4",
    v6: "v6",
    interface_name: "interface_name",
    enabled: "enabled",
} }
json_struct! { decode FindJson = "dhcpd"."findActiveServerReq" {
    interface: "interface",
} }
json_struct! { encode InterfaceJson = "dhcpd"."netInterfaceJSON" {
    name: "name",
    hardware_address: "hardware_address",
    flags: "flags",
    gateway_ip: "gateway_ip",
    ipv4_addresses: "ipv4_addresses",
    ipv6_addresses: "ipv6_addresses",
} }
json_struct! { encode OtherJson = "dhcpd"."dhcpSearchOtherResult" {
    found: "found" omitempty,
    error: "error" omitempty,
} }
json_struct! { encode StaticIpJson = "dhcpd"."dhcpStaticIPStatus" {
    status: "static",
    ip: "ip" omitempty,
    error: "error" omitempty,
} }
json_struct! { encode SearchV4Json = "dhcpd"."dhcpSearchV4Result" {
    other_server: "other_server",
    static_ip: "static_ip",
} }
json_struct! { encode SearchV6Json = "dhcpd"."dhcpSearchV6Result" {
    other_server: "other_server",
} }
json_struct! { encode SearchJson = "dhcpd"."dhcpSearchResult" {
    v4: "v4",
    v6: "v6",
} }

fn empty() -> HttpResponse {
    HttpResponse {
        status: 200,
        json: false,
        body: Vec::new(),
    }
}

/// `http.Error`.
fn error(status: u16, message: impl std::fmt::Display) -> HttpResponse {
    HttpResponse {
        status,
        json: false,
        body: format!("{message}\n").into_bytes(),
    }
}

fn json<T: Encode>(value: &T) -> HttpResponse {
    let mut body = Vec::new();
    match agh_json::append_line(&mut body, value) {
        Ok(()) => HttpResponse {
            status: 200,
            json: true,
            body,
        },
        Err(err) => error(500, err),
    }
}

/// Decodes the first JSON value of the body.
fn decode<T: Decode>(body: &[u8], value: &mut T) -> Result<(), agh_json::Error> {
    Decoder::new(body).decode(value)
}

fn parse_lease(body: &[u8]) -> Result<Lease, String> {
    let mut lease = StaticJson::default();
    decode(body, &mut lease).map_err(|e| format!("decoding json: {e}"))?;
    if !lease.ip.is_valid() {
        return Err("invalid ip".to_owned());
    }
    let mac =
        Mac::parse(&lease.mac).map_err(|e| format!("parsing: couldn't parse MAC address: {e}"))?;
    let address = lease.ip.unmap();
    let zone = String::from_utf8_lossy(address.zone()).into_owned();
    let ip = address
        .with_zone("")
        .to_std()
        .ok_or_else(|| "invalid ip".to_owned())?;

    Ok(Lease {
        ip,
        zone,
        expiry: agh_json::Time::default(),
        hostname: lease.hostname,
        mac: mac.as_bytes().to_vec(),
        is_static: true,
    })
}

#[derive(Clone, Copy)]
enum LeaseChange {
    Add,
    Remove,
    Update,
}

impl Dhcp {
    /// Serves a request for a `/control/dhcp/` route. Returns `None` for a
    /// method and path that the DHCP service does not register.
    pub fn handle_http(
        self: &Arc<Self>,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Option<HttpResponse> {
        let route = path.strip_prefix("/control/dhcp/")?;
        let response = match (method, route) {
            ("GET", "status") => self.status(),
            ("GET", "interfaces") => self.list_interfaces(),
            ("POST", "set_config") => self.set_config(body),
            ("POST", "find_active_dhcp") => self.find_active(body),
            ("POST", "add_static_lease") => self.change_lease(body, LeaseChange::Add),
            ("POST", "remove_static_lease") => self.change_lease(body, LeaseChange::Remove),
            ("POST", "update_static_lease") => self.change_lease(body, LeaseChange::Update),
            ("POST", "reset") => self.reset(),
            ("POST", "reset_leases") => self.reset_leases(),
            _ => return None,
        };

        Some(response)
    }

    fn status(&self) -> HttpResponse {
        let state = self.state.lock();
        let v4 = state.v4.settings.clone().unwrap_or_default();
        let v6 = state.v6.settings.clone();
        let mut leases = self.leases_locked(&state);
        leases.sort_by_key(|l| !l.is_static);
        let dynamic = leases.iter().position(|l| !l.is_static);
        let (statics, dynamic) = leases.split_at(dynamic.unwrap_or(leases.len()));

        json(&StatusJson {
            interface_name: state.interface_name.clone(),
            v4: V4Json {
                gateway_ip: v4.gateway_ip,
                range_start: v4.range_start,
                range_end: v4.range_end,
                subnet_mask: v4.subnet_mask,
                lease_duration: v4.lease_duration,
            },
            v6: V6Json {
                range_start: v6.range_start,
                lease_duration: v6.lease_duration,
            },
            leases: dynamic
                .iter()
                .map(|l| DynamicJson {
                    mac: format_mac(&l.mac),
                    ip: Addr::from(l.ip).with_zone(&l.zone),
                    hostname: l.hostname.clone(),
                    expires: rfc3339(l.expiry),
                })
                .collect::<Vec<_>>()
                .into(),
            static_leases: statics
                .iter()
                .map(|l| StaticJson {
                    mac: format_mac(&l.mac),
                    ip: Addr::from(l.ip).with_zone(&l.zone),
                    hostname: l.hostname.clone(),
                })
                .collect::<Vec<_>>()
                .into(),
            enabled: state.enabled,
        })
    }

    fn list_interfaces(&self) -> HttpResponse {
        let interfaces = match self.host.interfaces() {
            Ok(interfaces) => interfaces,
            Err(err) => return error(500, format!("Couldn't get interfaces: {err}")),
        };
        let mut response = BTreeMap::<String, InterfaceJson>::new();
        for iface in interfaces {
            if iface.loopback || !iface.broadcast {
                continue;
            }
            let v4: Vec<Addr> = iface
                .v4
                .iter()
                .filter(|ip| !ip.is_link_local())
                .map(|ip| (*ip).into())
                .collect();
            let v6: Vec<Addr> = iface
                .v6
                .iter()
                .filter(|ip| !ip.is_unicast_link_local())
                .map(|ip| (*ip).into())
                .collect();
            if v4.is_empty() && v6.is_empty() {
                continue;
            }
            let gateway = self.host.gateway_ip(&iface.name);
            let nil_if_empty = |v: Vec<Addr>| GoSlice::from((!v.is_empty()).then_some(v));
            response.insert(
                iface.name.clone(),
                InterfaceJson {
                    hardware_address: format_mac(&iface.mac),
                    name: iface.name,
                    flags: iface.flags,
                    gateway_ip: gateway.map(Addr::from).unwrap_or_default(),
                    ipv4_addresses: nil_if_empty(v4),
                    ipv6_addresses: nil_if_empty(v6),
                },
            );
        }

        json(&response)
    }

    fn find_active(&self, body: &[u8]) -> HttpResponse {
        let mut request = FindJson::default();
        if let Err(err) = decode(body, &mut request) {
            return error(400, format!("reading req: {err}"));
        }
        let name = request.interface;
        if name.is_empty() {
            return error(400, "empty interface name");
        }
        let mut result = SearchJson::default();
        result.v4.other_server.found = "no".to_owned();
        result.v4.static_ip.status = "yes".to_owned();
        result.v6.other_server.found = "no".to_owned();
        match self.host.has_static_ip(&name) {
            Ok(true) => {}
            Ok(false) => {
                result.v4.static_ip.status = "no".to_owned();
                result.v4.static_ip.ip = self.host.subnet_text(&name);
            }
            Err(StaticIpError::Unknown(err) | StaticIpError::Other(err)) => {
                result.v4.static_ip.status = "error".to_owned();
                result.v4.static_ip.error = err;
            }
        }
        let (v4, v6) = self.host.check_other_dhcp(&name);
        for (found, other) in [
            (v4, &mut result.v4.other_server),
            (v6, &mut result.v6.other_server),
        ] {
            match found {
                Err(err) => {
                    other.found = "error".to_owned();
                    other.error = err;
                }
                Ok(true) => other.found = "yes".to_owned(),
                Ok(false) => {}
            }
        }

        json(&result)
    }

    fn change_lease(&self, body: &[u8], change: LeaseChange) -> HttpResponse {
        let lease = match parse_lease(body) {
            Ok(lease) => lease,
            Err(err) => return error(400, err),
        };
        let v4 = matches!(lease.ip, IpAddr::V4(_));
        let result = self.update(|state| match (change, v4) {
            (LeaseChange::Add, true) => state.v4.server.add_static_lease(lease),
            (LeaseChange::Add, false) => state.v6.server.add_static_lease(lease),
            (LeaseChange::Remove, true) => state.v4.server.remove_static_lease(&lease),
            (LeaseChange::Remove, false) => state.v6.server.remove_static_lease(&lease),
            (LeaseChange::Update, true) => state.v4.server.update_static_lease(lease),
            (LeaseChange::Update, false) => state.v6.server.update_static_lease(lease),
        });
        match result {
            Ok(()) => empty(),
            Err(err) => error(400, err),
        }
    }

    fn set_config(self: &Arc<Self>, body: &[u8]) -> HttpResponse {
        let mut conf = SetConfigJson::default();
        let (conf4, conf6) = {
            let state = self.state.lock();
            conf.enabled = state.enabled.into();
            conf.interface_name.clone_from(&state.interface_name);
            (state.conf4.clone(), state.conf6.clone())
        };
        if let Err(err) = decode(body, &mut conf) {
            return error(400, format!("failed to parse new dhcp config json: {err}"));
        }
        let enabled = conf.enabled == NullBool::True;

        let mut v4_enabled = false;
        let mut v4 = None;
        if let Some(request) = conf.v4 {
            let current = self.state.lock().v4.settings.clone();
            // The options and the probe timeout are not part of the request.
            let kept = current.unwrap_or(conf4);
            let settings = V4Settings {
                gateway_ip: request.gateway_ip,
                subnet_mask: request.subnet_mask,
                range_start: request.range_start,
                range_end: request.range_end,
                lease_duration: request.lease_duration,
                icmp_timeout: kept.icmp_timeout,
                options: kept.options,
            };
            let on = enabled && settings.range_start.is_valid();
            let (server, err) = new_v4(settings, on);
            if let Some(err) = err {
                return error(400, format!("bad dhcpv4 configuration: {err}"));
            }
            v4_enabled = server.enabled;
            v4 = Some(server);
        }
        let mut v6_enabled = false;
        let mut v6 = None;
        if let Some(request) = conf.v6 {
            let settings = V6Settings {
                range_start: request.range_start,
                lease_duration: request.lease_duration,
                ra_slaac_only: conf6.ra_slaac_only,
                ra_allow_slaac: conf6.ra_allow_slaac,
            };
            v6_enabled = enabled && is_ipv6(&settings.range_start);
            let (server, err) = new_v6(settings, v6_enabled);
            if let Some(err) = err {
                return error(400, format!("bad dhcpv6 configuration: {err}"));
            }
            v6 = Some(server);
        }
        if enabled && !v4_enabled && !v6_enabled {
            return error(400, "dhcpv4 or dhcpv6 configuration must be complete");
        }

        self.stop();
        let now_enabled = {
            let mut state = self.state.lock();
            if conf.enabled != NullBool::Null {
                state.enabled = enabled;
            }
            if !conf.interface_name.is_empty() {
                state.interface_name.clone_from(&conf.interface_name);
            }
            if let Some(v4) = v4 {
                state.v4 = v4;
            }
            if let Some(v6) = v6 {
                state.v6 = v6;
            }
            state.enabled
        };
        self.config_modified();
        let loaded = self.load_db(&mut self.state.lock());
        if let Err(err) = loaded {
            return error(500, format!("loading leases db: {err}"));
        }
        if now_enabled && let Err((status, err)) = self.enable(&conf.interface_name) {
            return error(status, format!("enabling dhcp: {err}"));
        }

        empty()
    }

    /// `enableDHCP`.
    fn enable(self: &Arc<Self>, name: &str) -> Result<(), (u16, String)> {
        let has_static = match self.host.has_static_ip(name) {
            Ok(has) => has,
            Err(StaticIpError::Unknown(_)) => true,
            Err(StaticIpError::Other(err)) => {
                return Err((500, format!("checking static ip: {err}")));
            }
        };
        if !has_static {
            self.host
                .set_static_ip(name)
                .map_err(|e| (500, format!("setting static ip: {e}")))?;
        }

        self.start()
            .map_err(|e| (400, format!("starting dhcp server: {e}")))
    }

    fn reset(&self) -> HttpResponse {
        self.stop();
        if let Err(err) = std::fs::remove_file(self.db_path())
            && err.kind() != std::io::ErrorKind::NotFound
        {
            self.host
                .log_error(&format!("failed to remove database file: {err}"));
        }
        {
            let mut state = self.state.lock();
            state.enabled = false;
            state.interface_name.clear();
            state.conf4 = V4Settings::default();
            state.conf6 = V6Settings::default();
            // The configuration does not validate, so the server is not set up.
            state.v4 = new_v4(
                V4Settings {
                    lease_duration: DAY,
                    icmp_timeout: ICMP_TIMEOUT,
                    ..V4Settings::default()
                },
                false,
            )
            .0;
            state.v6 = new_v6(
                V6Settings {
                    lease_duration: DAY,
                    ..V6Settings::default()
                },
                false,
            )
            .0;
        }
        self.config_modified();

        empty()
    }

    fn reset_leases(&self) -> HttpResponse {
        let result = self.reset_leases_locked(&mut self.state.lock());
        match result {
            Ok(()) => empty(),
            Err(err) => error(500, format!("resetting leases: {err}")),
        }
    }
}
