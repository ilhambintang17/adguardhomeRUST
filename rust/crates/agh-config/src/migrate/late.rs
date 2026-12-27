//! Versions 15 to 35.

use agh_base::duration::Duration;
use agh_base::netip::{Addr, AddrPort};

use super::Migrator;
use super::early::duration;
use super::object::{Kind, Obj, Step, field, join, map, move_val, yobj};
use crate::path;
use crate::yaml::{Value, value_type_name};

pub(super) fn v15(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    let mut qlog = map([
        ("ignored", Value::Seq(Vec::new())),
        ("enabled", Value::Bool(true)),
        ("file_enabled", Value::Bool(true)),
        ("interval", Value::str("2160h")),
        ("size_memory", Value::Int(1000)),
    ]);
    let moved = join(
        [
            ("querylog_enabled", "enabled", Kind::Bool),
            ("querylog_file_enabled", "file_enabled", Kind::Bool),
            ("querylog_interval", "interval", Kind::Any),
            ("querylog_size_memory", "size_memory", Kind::Int),
        ]
        .map(|(from, to, kind)| dns.move_into(&mut qlog, from, to, kind)),
    );
    conf.insert(b"querylog".to_vec(), Value::Map(qlog));

    moved
}

pub(super) fn v16(_: &Migrator, conf: &mut Obj) -> Step {
    const KEY: &str = "statistics_interval";
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    let mut stats = map([
        ("enabled", Value::Bool(true)),
        ("interval", Value::Int(1)),
        ("ignored", Value::Seq(Vec::new())),
    ]);
    let interval = dns.field(KEY, Kind::Int);
    if let Ok(Some(Value::Int(n))) = interval {
        if n == 0 {
            stats.insert(b"enabled".to_vec(), Value::Bool(false));
        } else {
            stats.insert(b"interval".to_vec(), Value::Int(n));
        }
        dns.remove(KEY);
    }
    conf.insert(b"statistics".to_vec(), Value::Map(stats));

    interval.map(|_| ())
}

pub(super) fn v17(_: &Migrator, conf: &mut Obj) -> Step {
    const KEY: &str = "edns_client_subnet";
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    // Go ignores a value of a wrong type here.
    let enabled = matches!(dns.field(KEY, Kind::Bool), Ok(Some(Value::Bool(true))));
    let subnet = map([
        ("enabled", Value::Bool(enabled)),
        ("use_custom", Value::Bool(false)),
        ("custom_ip", Value::str("")),
    ]);

    dns.set(KEY, Value::Map(subnet))
}

/// The safe search settings of version 18.
fn safe_search() -> Obj {
    map([
        "enabled",
        "bing",
        "duckduckgo",
        "google",
        "pixabay",
        "yandex",
        "youtube",
    ]
    .map(|k| (k, Value::Bool(true))))
}

pub(super) fn v18(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    let mut search = safe_search();
    let moved = dns.move_into(&mut search, "safesearch_enabled", "enabled", Kind::Bool);
    dns.set("safe_search", Value::Map(search))?;

    moved
}

pub(super) fn v19(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut clients) = yobj(conf, "clients")? else {
        return Ok(());
    };
    // Go ignores a value of a wrong type here.
    let Ok(Some(persistent)) = clients.seq("persistent") else {
        return Ok(());
    };
    for p in persistent {
        let Value::Map(c) = p else {
            continue;
        };
        let mut search = safe_search();
        // Go only logs the error.
        let _logged = move_val(c, &mut search, "safesearch_enabled", "enabled", Kind::Bool);
        c.insert(b"safe_search".to_vec(), Value::Map(search));
    }

    Ok(())
}

pub(super) fn v20(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut stats) = yobj(conf, "statistics")? else {
        return Ok(());
    };
    let days = match stats.field("interval", Kind::Int)? {
        Some(Value::Int(n)) if n != 0 => n,
        _ => 1,
    };

    stats.set("interval", duration(days, Duration::DAY))
}

/// The empty schedule of the blocked services.
fn local_schedule() -> Value {
    Value::Map(map([("time_zone", Value::str("Local"))]))
}

pub(super) fn v21(_: &Migrator, conf: &mut Obj) -> Step {
    const KEY: &str = "blocked_services";
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    let mut services = map([("schedule", local_schedule())]);
    dns.move_into(&mut services, KEY, "ids", Kind::Seq)?;

    dns.set(KEY, Value::Map(services))
}

pub(super) fn v22(_: &Migrator, conf: &mut Obj) -> Step {
    const KEY: &str = "blocked_services";
    let Some(mut clients) = yobj(conf, "clients")? else {
        return Ok(());
    };
    let Some(persistent) = clients.seq("persistent")? else {
        return Ok(());
    };
    for (i, p) in persistent.iter_mut().enumerate() {
        let Value::Map(c) = p else {
            return Err(format!(
                "persistent client at index {i}: unexpected type {}",
                value_type_name(p)
            ));
        };
        let ids =
            field(c, KEY, Kind::Seq).map_err(|e| format!("persistent client at index {i}: {e}"))?;
        let Some(ids) = ids else {
            continue;
        };
        let services = map([("ids", ids), ("schedule", local_schedule())]);
        c.insert(KEY.as_bytes().to_vec(), Value::Map(services));
    }

    Ok(())
}

pub(super) fn v23(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(Value::Str(bind_host)) = field(conf, "bind_host", Kind::Str)? else {
        return Ok(());
    };
    let address = Addr::parse(&bind_host).map_err(|_| {
        format!(
            "invalid bind_host value: {}",
            String::from_utf8_lossy(&bind_host)
        )
    })?;
    let number = |key| -> Result<i64, String> {
        Ok(match field(conf, key, Kind::Int)? {
            Some(Value::Int(n)) => n,
            _ => 0,
        })
    };
    // Go truncates the port.
    let port = number("bind_port")? as u16;
    let ttl = number("web_session_ttl")?;

    let http = map([
        (
            "address",
            Value::str(AddrPort::new(address, port).to_bytes().to_vec()),
        ),
        ("session_ttl", duration(ttl, Duration::HOUR)),
    ]);
    conf.insert(b"http".to_vec(), Value::Map(http));
    for key in ["bind_host", "bind_port", "web_session_ttl"] {
        conf.remove(key.as_bytes());
    }

    Ok(())
}

pub(super) fn v24(_: &Migrator, conf: &mut Obj) -> Step {
    let mut log = Obj::new();
    join(
        [
            ("log_file", "file", Kind::Str),
            ("log_max_backups", "max_backups", Kind::Int),
            ("log_max_size", "max_size", Kind::Int),
            ("log_max_age", "max_age", Kind::Int),
            ("log_compress", "compress", Kind::Bool),
            ("log_localtime", "local_time", Kind::Bool),
            ("verbose", "verbose", Kind::Bool),
        ]
        .map(|(from, to, kind)| move_val(conf, &mut log, from, to, kind)),
    )?;
    if !log.is_empty() {
        conf.insert(b"log".to_vec(), Value::Map(log));
    }

    Ok(())
}

pub(super) fn v25(_: &Migrator, conf: &mut Obj) -> Step {
    if yobj(conf, "http")?.is_none() {
        return Ok(());
    }
    let mut pprof = map([("enabled", Value::Bool(false)), ("port", Value::Int(6060))]);
    move_val(conf, &mut pprof, "debug_pprof", "enabled", Kind::Bool)?;
    if let Some(mut http) = yobj(conf, "http")? {
        http.set("pprof", Value::Map(pprof))?;
    }

    Ok(())
}

pub(super) fn v26(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    let mut filtering = Obj::new();
    join(
        [
            ("filtering_enabled", Kind::Bool),
            ("filters_update_interval", Kind::Int),
            ("parental_enabled", Kind::Bool),
            ("safebrowsing_enabled", Kind::Bool),
            ("safebrowsing_cache_size", Kind::Int),
            ("safesearch_cache_size", Kind::Int),
            ("parental_cache_size", Kind::Int),
            ("safe_search", Kind::Map),
            ("rewrites", Kind::Seq),
            ("blocked_services", Kind::Map),
            ("protection_enabled", Kind::Bool),
            ("blocking_mode", Kind::Str),
            ("blocking_ipv4", Kind::Str),
            ("blocking_ipv6", Kind::Str),
            ("blocked_response_ttl", Kind::Int),
            ("protection_disabled_until", Kind::Any),
            ("parental_block_host", Kind::Str),
            ("safebrowsing_block_host", Kind::Str),
        ]
        .map(|(key, kind)| dns.move_into(&mut filtering, key, key, kind)),
    )?;
    if !filtering.is_empty() {
        conf.insert(b"filtering".to_vec(), Value::Map(filtering));
    }

    Ok(())
}

pub(super) fn v27(_: &Migrator, conf: &mut Obj) -> Step {
    for key in ["querylog", "statistics"] {
        let Some(mut obj) = yobj(conf, key)? else {
            continue;
        };
        let Some(ignored) = obj.seq("ignored")? else {
            continue;
        };
        for host in ignored {
            if matches!(host, Value::Str(s) if s == b".") {
                *host = Value::str("|.^");
            }
        }
    }

    Ok(())
}

pub(super) fn v28(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    // Go ignores values of a wrong type here.
    let is_set = |key| matches!(dns.field(key, Kind::Bool), Ok(Some(Value::Bool(true))));
    let mode = if is_set("all_servers") {
        "parallel"
    } else if is_set("fastest_addr") {
        "fastest_addr"
    } else {
        "load_balance"
    };
    dns.set("upstream_mode", Value::str(mode))?;
    dns.remove("all_servers");
    dns.remove("fastest_addr");

    Ok(())
}

pub(super) fn v29(m: &Migrator, conf: &mut Obj) -> Step {
    let Some(Value::Seq(filters)) = field(conf, "filters", Kind::Seq)? else {
        return Ok(());
    };
    let mut paths = vec![Value::str(path::join(&[&m.data_dir, "userfilters", "*"]))];
    for (i, f) in filters.iter().enumerate() {
        let Value::Map(f) = f else {
            return Err(format!(
                "filters: at index {i}: expected object, got {}",
                value_type_name(f)
            ));
        };
        if let Some(Value::Str(url)) = f.get(b"url".as_slice())
            && url.starts_with(b"/")
        {
            paths.push(Value::Str(url.clone()));
        }
    }
    let Some(mut filtering) = yobj(conf, "filtering")? else {
        return Ok(());
    };

    filtering.set("safe_fs_patterns", Value::Seq(paths))
}

pub(super) fn v30(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    let Some(Value::Int(size)) = dns.field("cache_size", Kind::Int)? else {
        return Ok(());
    };

    dns.set("cache_enabled", Value::Bool(size > 0))
}

pub(super) fn v31(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut filtering) = yobj(conf, "filtering")? else {
        return Ok(());
    };
    let Some(rewrites) = filtering.seq("rewrites")? else {
        return Ok(());
    };
    for r in rewrites {
        if let Value::Map(r) = r {
            r.insert(b"enabled".to_vec(), Value::Bool(true));
        }
    }

    Ok(())
}

pub(super) fn v32(_: &Migrator, conf: &mut Obj) -> Step {
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    dns.set("cache_optimistic_answer_ttl", Value::str("30s"))?;

    dns.set("cache_optimistic_max_age", Value::str("12h"))
}

pub(super) fn v33(_: &Migrator, conf: &mut Obj) -> Step {
    for key in ["querylog", "statistics"] {
        let Some(mut obj) = yobj(conf, key)? else {
            return Ok(());
        };
        let Some(ignored) = obj.seq("ignored")? else {
            return Ok(());
        };
        let enabled = !ignored.is_empty();
        obj.set("ignored_enabled", Value::Bool(enabled))?;
    }

    Ok(())
}

pub(super) fn v34(_: &Migrator, conf: &mut Obj) -> Step {
    const OLD: &str = "allow_unencrypted_doh";
    if yobj(conf, "http")?.is_none() {
        return Ok(());
    }
    let Some(mut tls) = yobj(conf, "tls")? else {
        return Ok(());
    };
    let routes = [
        "GET /dns-query",
        "POST /dns-query",
        "GET /dns-query/{ClientID}",
        "POST /dns-query/{ClientID}",
    ];
    let mut doh = map([("routes", Value::Seq(routes.map(Value::str).to_vec()))]);
    let moved = tls.move_into(&mut doh, OLD, "insecure_enabled", Kind::Bool);
    if let Some(mut http) = yobj(conf, "http")? {
        http.set("doh", Value::Map(doh))?;
    }

    moved
}

pub(super) fn v35(m: &Migrator, conf: &mut Obj) -> Step {
    if !m.legacy_no_etc_hosts {
        return Ok(());
    }
    let Some(mut dns) = yobj(conf, "dns")? else {
        return Ok(());
    };
    dns.set("hostsfile_enabled", Value::Bool(false))?;

    let Some(mut clients) = yobj(conf, "clients")? else {
        return Ok(());
    };
    let Some(mut sources) = clients.obj("runtime_sources")? else {
        return Ok(());
    };

    sources.set("hosts", Value::Bool(false))
}
