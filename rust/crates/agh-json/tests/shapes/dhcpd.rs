use super::*;

#[derive(Clone, Debug, Default)]
pub struct V4ServerConfJson {
    pub gateway_ip: Addr,
    pub range_start: Addr,
    pub range_end: Addr,
    pub subnet_mask: Addr,
    pub lease_duration: u32,
}

json_struct! {
    decode encode V4ServerConfJson = "dhcpd"."v4ServerConfJSON" {
        gateway_ip: "gateway_ip",
        range_start: "range_start",
        range_end: "range_end",
        subnet_mask: "subnet_mask",
        lease_duration: "lease_duration",
    }
}

#[derive(Clone, Debug, Default)]
pub struct V6ServerConfJson {
    pub range_start: Addr,
    pub lease_duration: u32,
}

json_struct! {
    decode encode V6ServerConfJson = "dhcpd"."v6ServerConfJSON" {
        range_start: "range_start",
        lease_duration: "lease_duration",
    }
}

#[derive(Clone, Debug, Default)]
pub struct DhcpServerConfigJson {
    pub v4: Option<V4ServerConfJson>,
    pub v6: Option<V6ServerConfJson>,
    pub interface_name: String,
    pub enabled: NullBool,
}

json_struct! {
    decode encode DhcpServerConfigJson = "dhcpd"."dhcpServerConfigJSON" {
        v4: "v4",
        v6: "v6",
        interface_name: "interface_name",
        enabled: "enabled",
    }
}

#[derive(Clone, Debug, Default)]
pub struct LeaseStatic {
    pub hw_addr: String,
    pub ip: Addr,
    pub hostname: String,
}

json_struct! {
    decode encode LeaseStatic = "dhcpd"."leaseStatic" {
        hw_addr: "mac",
        ip: "ip",
        hostname: "hostname",
    }
}

#[derive(Clone, Debug, Default)]
pub struct FindActiveServerReq {
    pub interface: String,
}

json_struct! {
    decode encode FindActiveServerReq = "dhcpd"."findActiveServerReq" {
        interface: "interface",
    }
}
