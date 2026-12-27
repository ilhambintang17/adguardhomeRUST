//! Versions 1 to 14.

use std::fs;

use agh_base::duration::{DayDuration, Duration};
use agh_base::netutil;
use agh_base::url::Url;

use super::Migrator;
use super::object::{Kind, Obj, Step, field, join, map, move_val, rename, seq, yobj};
use crate::yaml::{Value, value_type_name};

/// Deletes a file of an old version.  A failure doesn't stop the migration.
fn remove_old(m: &Migrator, name: &str) {
    let _ignored = fs::remove_file(m.working_dir.join(name));
}

pub(super) fn v1(m: &Migrator, _conf: &mut Obj) -> Step {
    remove_old(m, "dnsfilter.txt");

    Ok(())
}

pub(super) fn v2(m: &Migrator, conf: &mut Obj) -> Step {
    remove_old(m, "Corefile");

    rename(conf, "coredns", "dns", Kind::Any)
}

pub(super) fn v3(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    if let Some(v) = dns.field("bootstrap_dns", Kind::Any)? {
        dns.set("bootstrap_dns", Value::Seq(vec![v]))?;
    }

    Ok(())
}

pub(super) fn v4(_: &Migrator, conf: &mut Obj) -> Step {
    // Go ignores a value of a wrong type here.
    let Ok(Some(clients)) = seq(conf, "clients") else {
        return Ok(());
    };
    for c in clients {
        if let Value::Map(c) = c {
            c.insert(b"use_global_blocked_services".to_vec(), Value::Bool(true));
        }
    }

    Ok(())
}

/// `bcrypt.DefaultCost` of Go.
const COST: u32 = 10;

/// The longest password that bcrypt accepts.
const MAX_PASSWORD_LEN: usize = 72;

fn hash_password(password: &[u8]) -> Result<String, String> {
    const PREFIX: &str = "generating password hash: ";

    if password.len() > MAX_PASSWORD_LEN {
        return Err(format!("{PREFIX}bcrypt: password length exceeds 72 bytes"));
    }

    bcrypt::hash_with_result(password, COST)
        .map(|parts| parts.format_for_version(bcrypt::Version::TwoA))
        .map_err(|e| format!("{PREFIX}{e}"))
}

pub(super) fn v5(_: &Migrator, conf: &mut Obj) -> Step {
    let mut user = Obj::new();
    move_val(conf, &mut user, "auth_name", "name", Kind::Str)?;
    let Some(Value::Str(password)) = field(conf, "auth_pass", Kind::Str)? else {
        return Ok(());
    };
    conf.remove(b"auth_pass".as_slice());

    let hash = hash_password(&password)?;
    user.insert(b"password".to_vec(), Value::str(hash));
    conf.insert(b"users".to_vec(), Value::Seq(vec![Value::Map(user)]));

    Ok(())
}

pub(super) fn v6(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(clients) = seq(conf, "clients")? else {
        return Ok(());
    };
    for (i, client) in clients.iter_mut().enumerate() {
        let Value::Map(c) = client else {
            return Err(format!(
                "unexpected type of client at index {i}: {}",
                value_type_name(client)
            ));
        };
        let mut ids = Vec::new();
        for key in ["ip", "mac"] {
            let val = field(c, key, Kind::Str).map_err(|e| format!("client at index {i}: {e}"))?;
            if let Some(Value::Str(val)) = val
                && !val.is_empty()
            {
                ids.push(Value::Str(val));
            }
        }
        c.insert(b"ids".to_vec(), Value::Seq(ids));
    }

    Ok(())
}

pub(super) fn v7(_: &Migrator, conf: &mut Obj) -> Step {
    // Go ignores a value of a wrong type here.
    let Ok(Some(mut dhcp)) = yobj(conf, "dhcp") else {
        return Ok(());
    };
    let mut v4 = Obj::new();
    join(
        [
            ("gateway_ip", Kind::Str),
            ("subnet_mask", Kind::Str),
            ("range_start", Kind::Str),
            ("range_end", Kind::Str),
            ("lease_duration", Kind::Int),
            ("icmp_timeout_msec", Kind::Int),
        ]
        .map(|(key, kind)| dhcp.move_into(&mut v4, key, key, kind)),
    )?;

    dhcp.set("dhcpv4", Value::Map(v4))
}

pub(super) fn v8(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    let Some(bind_host) = dns.field("bind_host", Kind::Str)? else {
        return Ok(());
    };
    dns.remove("bind_host");

    dns.set("bind_hosts", Value::Seq(vec![bind_host]))
}

pub(super) fn v9(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };

    dns.rename("autohost_tld", "local_domain_name", Kind::Str)
}

/// The port of DNS-over-QUIC in version 10.
const QUIC_PORT: u16 = 784;

/// Adds the port to a `quic://` upstream that has none.
fn add_quic_port(upstream: &[u8]) -> Option<Vec<u8>> {
    if upstream.is_empty() || upstream.starts_with(b"#") {
        return None;
    }

    let mut domains: &[u8] = b"";
    let mut address = upstream;
    if let Some(after) = upstream.strip_prefix(b"[/") {
        let ends: Vec<usize> = after
            .windows(2)
            .enumerate()
            .filter(|&(_, w)| w == b"/]")
            .map(|(i, _)| i)
            .collect();
        let &[end] = ends.as_slice() else {
            return None;
        };
        let (head, tail) = upstream.split_at_checked(end + 4)?;
        domains = head;
        address = tail;
    }

    if !address.windows(3).any(|w| w == b"://") {
        return None;
    }
    let mut url = Url::parse(address).ok()?;
    if url.scheme != "quic" {
        return None;
    }
    let host = String::from_utf8_lossy(&url.host);
    if netutil::split_host(&host).ok()? != host {
        return None;
    }

    let mut host = url.host.to_vec();
    host.extend_from_slice(format!(":{QUIC_PORT}").as_bytes());
    url.host = host.into();

    let mut out = domains.to_vec();
    out.extend_from_slice(&url.to_bytes());

    Some(out)
}

pub(super) fn v10(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    for key in ["upstream_dns", "local_ptr_upstreams"] {
        let Some(Value::Seq(mut upstreams)) = dns.field(key, Kind::Seq)? else {
            continue;
        };
        for u in &mut upstreams {
            let Value::Str(s) = u else {
                return Err(format!(
                    "unexpected type of upstream field: {}",
                    value_type_name(u)
                ));
            };
            if let Some(with_port) = add_quic_port(s) {
                *s = with_port;
            }
        }
        dns.set(key, Value::Seq(upstreams))?;
    }

    Ok(())
}

pub(super) fn v11(_: &Migrator, conf: &mut Obj) -> Step {
    let rlimit = field(conf, "rlimit_nofile", Kind::Int)?.unwrap_or(Value::Int(0));
    conf.remove(b"rlimit_nofile".as_slice());
    let os = map([
        ("group", Value::str("")),
        ("rlimit_nofile", rlimit),
        ("user", Value::str("")),
    ]);
    conf.insert(b"os".to_vec(), Value::Map(os));

    Ok(())
}

/// The text of a `timeutil.Duration` of `n` units.
pub(super) fn duration(n: i64, unit: Duration) -> Value {
    Value::str(DayDuration(Duration(n.wrapping_mul(unit.0))).to_string())
}

pub(super) fn v12(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    let days = match dns.field("querylog_interval", Kind::Int)? {
        Some(Value::Int(n)) => n,
        _ => 90,
    };

    dns.set("querylog_interval", duration(days, Duration::DAY))
}

pub(super) fn v13(_: &Migrator, conf: &mut Obj) -> Step {
    if yobj(conf, "dns")?.is_none() {
        return Ok(());
    }
    if yobj(conf, "dhcp")?.is_none() {
        return Ok(());
    }

    const KEY: &str = "local_domain_name";
    let Some(dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    let Some(name) = dns.field(KEY, Kind::Str)? else {
        return Ok(());
    };
    if let Some(mut dhcp) = yobj(conf, "dhcp")? {
        dhcp.set(KEY, name)?;
    }
    if let Some(mut dns) = yobj(conf, "dns")? {
        dns.remove(KEY);
    }

    Ok(())
}

pub(super) fn v14(_: &Migrator, conf: &mut Obj) -> Step {
    let persistent = field(conf, "clients", Kind::Seq)?.unwrap_or_else(|| Value::Seq(Vec::new()));
    let mut runtime = map([
        ("whois", Value::Bool(true)),
        ("arp", Value::Bool(true)),
        ("rdns", Value::Bool(false)),
        ("dhcp", Value::Bool(true)),
        ("hosts", Value::Bool(true)),
    ]);

    let moved = match yobj(conf, "dns") {
        Ok(Some(mut dns)) => dns.move_into(&mut runtime, "resolve_clients", "rdns", Kind::Bool),
        Ok(None) => Ok(()),
        Err(e) => Err(e),
    };

    let clients = map([
        ("persistent", persistent),
        ("runtime_sources", Value::Map(runtime)),
    ]);
    conf.insert(b"clients".to_vec(), Value::Map(clients));

    moved
}
