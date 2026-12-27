use std::fs;
use std::net::IpAddr;
use std::path::Path;

use agh_json::Time;
use serde_json::Value;

use crate::{Error, Lease, Result};

/// Reads and writes the `leases.json` format used by the Go DHCP server.
pub struct LeaseDb;

impl LeaseDb {
    /// Reads leases from `path`. Invalid individual leases are ignored, as in
    /// the Go implementation. A missing file means an empty database.
    pub fn load(path: &Path) -> Result<Vec<Lease>> {
        let data = match fs::read(path) {
            Ok(data) => data,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        let parsed_root: Value = serde_json::from_slice(&data)?;
        if parsed_root.is_null() {
            return Ok(Vec::new());
        }
        let Some(root) = parsed_root.as_object() else {
            return Err(Error::InvalidDatabase("root must be an object"));
        };
        if let Some(version) = root.get("version")
            && !version.is_null()
            && version.as_i64().is_none()
        {
            return Err(Error::InvalidDatabase("version must be an integer"));
        }
        let Some(leases) = root.get("leases") else {
            return Ok(Vec::new());
        };
        if leases.is_null() {
            return Ok(Vec::new());
        }
        let rows = leases
            .as_array()
            .ok_or(Error::InvalidDatabase("leases must be an array"))?;

        Ok(rows.iter().filter_map(parse_lease).collect())
    }

    /// Writes leases in the compact field order and format used by Go.
    pub fn store(path: &Path, leases: &[Lease]) -> Result<()> {
        let mut rows: Vec<_> = leases
            .iter()
            .filter(|lease| lease.is_static || !lease.expiry.is_zero())
            .collect();
        rows.sort_by(|a, b| a.hostname.cmp(&b.hostname));

        let mut data = String::from("{\"version\":1,\"leases\":[");
        for (index, lease) in rows.iter().enumerate() {
            if index > 0 {
                data.push(',');
            }
            let expiry = if lease.is_static {
                String::new()
            } else {
                // `dbLease.fromLease` uses Go's time.RFC3339 layout, which
                // drops sub-second precision even though the JSON decoder
                // accepts RFC3339Nano values from older/external writers.
                let mut time = lease.expiry;
                time.nanos = 0;
                time.to_rfc3339_nano()
            };
            data.push_str("{\"expires\":");
            data.push_str(&serde_json::to_string(&expiry)?);
            data.push_str(",\"ip\":");
            data.push_str(&serde_json::to_string(&lease.ip.to_string())?);
            data.push_str(",\"hostname\":");
            data.push_str(&serde_json::to_string(&lease.hostname)?);
            data.push_str(",\"mac\":");
            data.push_str(&serde_json::to_string(&format_mac(&lease.mac))?);
            data.push_str(",\"static\":");
            data.push_str(if lease.is_static { "true" } else { "false" });
            data.push('}');
        }
        data.push_str("]}");
        agh_os::renameio::write_file(path, data.as_bytes(), 0o600)?;

        Ok(())
    }
}

fn parse_lease(value: &Value) -> Option<Lease> {
    let obj = value.as_object()?;
    let ip = obj.get("ip")?.as_str()?.parse::<IpAddr>().ok()?;
    let mac = parse_mac(obj.get("mac")?.as_str()?)?;
    let hostname = obj
        .get("hostname")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let is_static = obj.get("static").and_then(Value::as_bool).unwrap_or(false);
    let expiry = if is_static {
        Time::default()
    } else {
        Time::parse_rfc3339(obj.get("expires")?.as_str()?.as_bytes()).ok()?
    };

    Some(Lease {
        ip,
        expiry,
        hostname,
        mac,
        is_static,
    })
}

fn parse_mac(text: &str) -> Option<Vec<u8>> {
    let (radix, separator, group_len, group_count) = if text.contains(':') {
        (16, ':', 2, None)
    } else if text.contains('-') {
        (16, '-', 2, None)
    } else if text.contains('.') {
        (16, '.', 4, Some(3))
    } else {
        return None;
    };
    let groups: Vec<_> = text.split(separator).collect();
    if group_count.is_some_and(|n| groups.len() != n)
        || groups.is_empty()
        || groups.iter().any(|part| part.len() != group_len)
    {
        return None;
    }

    let mut bytes = Vec::with_capacity(groups.len() * group_len / 2);
    for group in groups {
        if group_len == 2 {
            bytes.push(u8::from_str_radix(group, radix).ok()?);
        } else {
            for pair in group.as_bytes().chunks_exact(2) {
                let pair = std::str::from_utf8(pair).ok()?;
                bytes.push(u8::from_str_radix(pair, radix).ok()?);
            }
        }
    }
    if !matches!(bytes.len(), 6 | 8 | 20) {
        return None;
    }

    Some(bytes)
}

fn format_mac(mac: &[u8]) -> String {
    let mut text = String::with_capacity(mac.len().saturating_mul(3).saturating_sub(1));
    for (index, byte) in mac.iter().enumerate() {
        if index > 0 {
            text.push(':');
        }
        text.push_str(&format!("{byte:02x}"));
    }

    text
}
