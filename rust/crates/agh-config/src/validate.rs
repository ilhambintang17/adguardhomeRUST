//! The checks of the loaded settings, `validateConfig` of `internal/home`.

use std::collections::BTreeMap;

use agh_base::netip::{Addr, Prefix};
use agh_base::quote::{quote, quote_slice};

use crate::codec::ByteSize;
use crate::model::{Config, Dhcpv4Config, WebUser};
use crate::routes;

/// The names of the cipher suites that Go considers secure.
const CIPHER_SUITES: [&str; 13] = [
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
];

const BLOCKING_MODES: [&str; 5] = ["custom_ip", "default", "null_ip", "nxdomain", "refused"];

const THEMES: [&str; 3] = ["auto", "light", "dark"];

/// The languages of the web interface.
const LANGUAGES: [&str; 36] = [
    "ar", "be", "bg", "cs", "da", "de", "en", "es", "fa", "fi", "fr", "hr", "hu", "id", "it", "ja",
    "ko", "nl", "no", "pl", "pt-br", "pt-pt", "ro", "ru", "si-lk", "sk", "sl", "sr-cs", "sv", "th",
    "tr", "uk", "vi", "zh-cn", "zh-hk", "zh-tw",
];

/// The longest interval of filter updates, in hours.
const MAX_UPDATE_INTERVAL: u32 = 365 * 24;

const NO_VALUE: &str = "no value";

fn join(errors: Vec<String>) -> Result<(), String> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

/// `validate.Append`.
fn append(errors: &mut Vec<String>, name: &str, result: Result<(), String>) {
    if let Err(e) = result {
        errors.push(format!("{name}: {e}"));
    }
}

fn bad_enum_bytes(value: &[u8], supported: &[&str]) -> String {
    format!(
        "bad enum value: {}, supported: {}",
        quote(value),
        quote_slice(supported)
    )
}

fn clients(conf: &Config) -> Result<(), String> {
    let clients = conf.clients.as_ref().ok_or(NO_VALUE)?;
    let mut errors = Vec::new();
    if clients.runtime_sources.is_none() {
        errors.push(format!("runtime_sources: {NO_VALUE}"));
    }
    for (i, c) in clients.persistent.iter().enumerate() {
        let error = match c {
            None => NO_VALUE.to_owned(),
            Some(c) if c.upstreams_cache_size.0 > u64::from(u32::MAX) => format!(
                "upstreams_cache_size: out of range: must be no greater than {}, got {}",
                ByteSize(u64::from(u32::MAX)),
                c.upstreams_cache_size
            ),
            Some(_) => continue,
        };
        errors.push(format!("persistent: at index {i}: {error}"));
    }

    join(errors)
}

fn ipv4(addr: &Addr) -> Result<Addr, String> {
    let v4 = addr.unmap();
    if v4.is_valid() && v4.is_4() {
        Ok(v4)
    } else {
        Err(format!("{} is not an IPv4", quote(&*addr.to_bytes())))
    }
}

fn text(addr: &Addr) -> String {
    String::from_utf8_lossy(&addr.to_bytes()).into_owned()
}

/// The length of a canonical mask, and zero for any other one.
fn mask_len(mask: Addr) -> i32 {
    let bits = mask.as_4().map_or(0, u32::from_be_bytes);
    if bits.count_ones() == bits.leading_ones() {
        bits.leading_ones() as i32
    } else {
        0
    }
}

fn dhcp_v4(c: &Dhcpv4Config) -> Result<(), String> {
    let mut errors = Vec::new();
    let mut check = |name: &str, addr: &Addr| {
        ipv4(addr).unwrap_or_else(|e| {
            errors.push(format!("{name}: {e}"));

            Addr::default()
        })
    };
    let gateway = check("gateway_ip", &c.gateway_ip);
    let mask = check("subnet_mask", &c.subnet_mask);
    let start = check("range_start", &c.range_start);
    let end = check("range_end", &c.range_end);
    join(errors)?;

    let range = format!("{}-{}", text(&c.range_start), text(&c.range_end));
    if start >= end {
        return Err(format!("invalid ip range: {range}"));
    }
    if start <= gateway && gateway <= end {
        return Err(format!(
            "gateway_ip: gateway ip {} in the ip range: {range}",
            text(&gateway)
        ));
    }

    let subnet = Prefix::from_addr(gateway, mask_len(mask));
    for (name, what, ip, original) in [
        ("range_start", "range start", start, &c.range_start),
        ("range_end", "range end", end, &c.range_end),
    ] {
        if !subnet.contains(ip) {
            return Err(format!(
                "{name}: {what} {} is outside network {}",
                text(original),
                subnet.to_text()
            ));
        }
    }

    Ok(())
}

fn dhcp(conf: &Config) -> Result<(), String> {
    let dhcp = conf.dhcp.as_ref().ok_or(NO_VALUE)?;
    if !dhcp.enabled {
        return Ok(());
    }

    let mut errors = Vec::new();
    if let Some(v4) = &dhcp.dhcpv4
        && v4.range_start.is_valid()
    {
        append(&mut errors, "dhcpv4", dhcp_v4(v4));
    }

    join(errors)
}

fn filtering(conf: &Config) -> Result<(), String> {
    let filtering = conf.filtering.as_ref().ok_or(NO_VALUE)?;
    let mut errors = Vec::new();
    if !filtering
        .blocking_mode
        .to_str()
        .is_some_and(|mode| BLOCKING_MODES.contains(&mode))
    {
        errors.push(format!(
            "blocking_mode: {}",
            bad_enum_bytes(&filtering.blocking_mode, &BLOCKING_MODES)
        ));
    }
    for (i, rewrite) in filtering.rewrites.iter().enumerate() {
        if rewrite.is_none() {
            errors.push(format!("rewrites: at index {i}: {NO_VALUE}"));
        }
    }

    join(errors)
}

fn http(conf: &Config) -> Result<(), String> {
    let mut errors = Vec::new();
    let doh = match &conf.http.doh {
        None => Err(NO_VALUE.to_owned()),
        Some(doh) => routes::validate(&doh.routes).map_err(|e| format!("routes: {e}")),
    };
    append(&mut errors, "doh", doh);
    if conf.http.pprof.is_none() {
        errors.push(format!("pprof: {NO_VALUE}"));
    }

    join(errors)
}

fn theme(conf: &Config) -> Result<(), String> {
    if conf
        .theme
        .to_str()
        .is_some_and(|theme| THEMES.contains(&theme))
    {
        Ok(())
    } else {
        Err(bad_enum_bytes(&conf.theme, &THEMES))
    }
}

fn tls(conf: &Config) -> Result<(), String> {
    match conf
        .tls
        .override_tls_ciphers
        .iter()
        .find(|c| !c.to_str().is_some_and(|s| CIPHER_SUITES.contains(&s)))
    {
        Some(c) => Err(format!("override_tls_ciphers: unknown cipher {}", quote(c))),
        None => Ok(()),
    }
}

fn user(user: Option<&WebUser>) -> Result<(), String> {
    let user = user.ok_or(NO_VALUE)?;
    let mut errors = Vec::new();
    if user.name.is_empty() {
        errors.push("name: empty value".to_owned());
    }
    if user.password_hash.is_empty() {
        errors.push("password: empty value".to_owned());
    }

    join(errors)
}

fn users(conf: &Config) -> Result<(), String> {
    let mut errors = Vec::new();
    for (i, u) in conf.users.0.iter().enumerate() {
        append(&mut errors, &format!("at index {i}"), user(u.as_deref()));
    }

    join(errors)
}

/// Returns the ports that appear more than once, as an error.
fn unique(kind: &str, ports: &[u16]) -> Option<String> {
    let mut count = BTreeMap::new();
    for &port in ports.iter().filter(|&&p| p != 0) {
        *count.entry(port).or_insert(0_u32) += 1;
    }
    let duplicated: Vec<String> = count
        .into_iter()
        .filter(|&(_, n)| n > 1)
        .map(|(p, _)| p.to_string())
        .collect();

    (!duplicated.is_empty()).then(|| {
        format!(
            "validating {kind} ports: duplicated values: [{}]",
            duplicated.join(" ")
        )
    })
}

fn ports(conf: &Config) -> Result<(), String> {
    let tls = &conf.tls;
    let mut tcp = vec![conf.http.address.port()];
    let mut udp = vec![conf.dns.port];
    if tls.enabled {
        tcp.extend([tls.port_https, tls.port_dns_over_tls, tls.port_dnscrypt]);
        udp.extend([tls.port_dns_over_quic, tls.port_dnscrypt]);
        if conf.dns.serve_http3 {
            udp.push(tls.port_https);
        }
    }

    join(
        [unique("tcp", &tcp), unique("udp", &udp)]
            .into_iter()
            .flatten()
            .collect(),
    )
}

/// The errors of [`check`].
#[derive(Debug)]
pub(crate) enum Invalid {
    /// An address of `dns.bind_hosts`, for which the caller may give a hint.
    BindHost(String),
    Other(String),
}

/// Checks the settings, corrects those that Go corrects, and adds Go's
/// warnings.
pub(crate) fn check(conf: &mut Config, warnings: &mut Vec<String>) -> Result<(), Invalid> {
    let mut errors = Vec::new();
    append(&mut errors, "clients", clients(conf));
    append(&mut errors, "dhcp", dhcp(conf));
    append(&mut errors, "filtering", filtering(conf));
    append(&mut errors, "http", http(conf));
    append(&mut errors, "theme", theme(conf));
    append(&mut errors, "tls", tls(conf));
    append(&mut errors, "users", users(conf));
    join(errors).map_err(Invalid::Other)?;

    if !conf.http.address.is_valid() {
        return Err(Invalid::Other(
            "http.address is not a valid ip address".to_owned(),
        ));
    }
    if let Some(i) = conf.dns.bind_hosts.iter().position(|a| !a.is_valid()) {
        return Err(Invalid::BindHost(format!(
            "dns.bind_hosts at index {i} is not a valid ip address"
        )));
    }
    ports(conf).map_err(Invalid::Other)?;

    if let Some(filtering) = &mut conf.filtering
        && filtering.filters_update_interval > MAX_UPDATE_INTERVAL
    {
        filtering.filters_update_interval = 24;
    }

    let no_routes = conf.http.doh.as_ref().is_some_and(|d| d.routes.is_empty());
    if conf.tls.enabled && conf.tls.port_https != 0 && no_routes {
        warnings
            .push("no dns-over-https routes configured; dns-over-https is not served".to_owned());
    }
    if conf.users.0.is_empty() {
        warnings.push("no users in the configuration file; authentication is disabled".to_owned());
    }
    if !conf.language.is_empty()
        && !conf
            .language
            .to_str()
            .is_some_and(|language| LANGUAGES.contains(&language))
    {
        warnings.push(format!("unsupported language: {}", conf.language));
        conf.language = agh_base::ByteString::default();
    }

    Ok(())
}
