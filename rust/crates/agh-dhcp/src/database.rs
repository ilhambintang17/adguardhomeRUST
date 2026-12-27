//! `leases.json`, `internal/dhcpd/db.go`.

use std::fs;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::Path;

use agh_base::netip::Addr;
use agh_base::netutil::{Mac, format_mac};
use agh_json::{Encode as _, GoSlice, Time, json_struct};
use agh_os::errno::PathError;

use crate::{Error, Lease, Result};

/// Reads and writes the `leases.json` format used by the Go DHCP server.
pub struct LeaseDb;

#[derive(Default)]
struct DbLeases {
    version: i64,
    leases: GoSlice<Option<DbLease>>,
}

#[derive(Default)]
struct DbLease {
    expires: String,
    ip: Addr,
    hostname: String,
    mac: String,
    is_static: bool,
}

json_struct! {
    decode DbLease = "dhcpd"."dbLease" {
        expires: "expires",
        ip: "ip",
        hostname: "hostname",
        mac: "mac",
        is_static: "static",
    }
}

json_struct! {
    decode DbLeases = "dhcpd"."dataLeases" {
        version: "version",
        leases: "leases",
    }
}

impl LeaseDb {
    /// Reads leases from `path`. Leases with a bad hardware address or expiry
    /// time are ignored, as in Go. A missing file means an empty database.
    pub fn load(path: &Path) -> Result<Vec<Lease>> {
        // `os.ReadFile` names the operation that failed.
        let failed =
            |op, err| Error::Validation(format!("reading db: {}", PathError::new(op, path, err)));
        let mut data = Vec::new();
        match fs::File::open(path) {
            Ok(mut file) => file.read_to_end(&mut data).map_err(|e| failed("read", e))?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(failed("open", err)),
        };
        let mut db = DbLeases::default();
        agh_json::unmarshal(&data, &mut db)
            .map_err(|e| Error::Validation(format!("decoding db: {e}")))?;

        let mut leases = Vec::new();
        for row in db.leases.into_vec().unwrap_or_default() {
            // Go panics on a `null` lease.
            let row = row.ok_or(Error::InvalidDatabase("lease is null"))?;
            leases.extend(to_lease(row));
        }

        Ok(leases)
    }

    /// Writes leases in the compact field order and format used by Go.
    pub fn store(path: &Path, leases: &[Lease]) -> Result<()> {
        let mut rows: Vec<_> = leases
            .iter()
            .filter(|lease| lease.is_static || !lease.expiry.is_zero())
            .collect();
        rows.sort_by(|a, b| a.hostname.cmp(&b.hostname));

        let mut data = b"{\"version\":1,\"leases\":[".to_vec();
        for (index, lease) in rows.iter().enumerate() {
            if index > 0 {
                data.push(b',');
            }
            let expiry = if lease.is_static {
                String::new()
            } else {
                rfc3339(lease.expiry)
            };
            let fields = [
                ("{\"expires\":", expiry),
                (",\"ip\":", lease.address()),
                (",\"hostname\":", lease.hostname.clone()),
                (",\"mac\":", format_mac(&lease.mac)),
            ];
            for (name, value) in fields {
                data.extend_from_slice(name.as_bytes());
                value
                    .encode(&mut data)
                    .map_err(|e| Error::Validation(e.to_string()))?;
            }
            data.extend_from_slice(b",\"static\":");
            data.extend_from_slice(if lease.is_static { b"true" } else { b"false" });
            data.push(b'}');
        }
        data.extend_from_slice(b"]}");
        agh_os::renameio::write_file(path, &data, 0o600)
            .map_err(|e| Error::Validation(format!("writing db: {e}")))?;

        Ok(())
    }
}

/// Go's `time.RFC3339` layout, which has no fraction of a second.
pub(crate) fn rfc3339(mut time: Time) -> String {
    time.nanos = 0;
    time.to_rfc3339_nano()
}

fn to_lease(row: DbLease) -> Option<Lease> {
    let mac = Mac::parse(&row.mac).ok()?.as_bytes().to_vec();
    let expiry = if row.is_static {
        Time::default()
    } else {
        Time::parse_rfc3339(row.expires.as_bytes()).ok()?
    };
    // An empty address is not supported.
    let zone = String::from_utf8_lossy(row.ip.zone()).into_owned();
    let ip: IpAddr = row.ip.with_zone("").to_std()?;

    Some(Lease {
        ip,
        zone,
        expiry,
        hostname: row.hostname,
        mac,
        is_static: row.is_static,
    })
}
