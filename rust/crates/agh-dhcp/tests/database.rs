use std::io::{BufRead as _, BufReader, BufWriter, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use agh_dhcp::{
    Lease, LeaseDb, LegacyV4Config, LegacyV4Server, LegacyV6Config, LegacyV6Server, V4ServerConf,
    validate_legacy_v4,
};
use agh_json::Time;
use serde_json::{Value, json};

struct Oracle {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    exe: PathBuf,
}

impl Oracle {
    fn start() -> std::io::Result<Self> {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .ok_or_else(|| std::io::Error::other("repository root not found"))?;
        let exe = root.join(format!(
            "rust/target/dhcp-oracle-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        let status = Command::new("go")
            .current_dir(root)
            .args(["build", "-o"])
            .arg(&exe)
            .arg("./rust/oracle/dhcp")
            .status()?;
        if !status.success() {
            return Err(std::io::Error::other("Go DHCP oracle did not build"));
        }
        let mut child = Command::new(&exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("Go oracle stdin unavailable"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("Go oracle stdout unavailable"))?;

        Ok(Self {
            child,
            stdin: BufWriter::new(stdin),
            stdout: BufReader::new(stdout),
            exe,
        })
    }

    fn call_envelope(&mut self, request: Value) -> Result<Value, Box<dyn std::error::Error>> {
        writeln!(self.stdin, "{}", request)?;
        self.stdin.flush()?;
        let mut line = String::new();
        self.stdout.read_line(&mut line)?;
        let response: Value = serde_json::from_str(&line)?;
        Ok(response)
    }

    fn call(&mut self, request: Value) -> Result<Value, Box<dyn std::error::Error>> {
        let response = self.call_envelope(request)?;
        if let Some(error) = response.get("err") {
            return Err(std::io::Error::other(error.to_string()).into());
        }

        Ok(response["ok"].clone())
    }

    fn legacy_db(&mut self, file: &[u8]) -> Result<Value, Box<dyn std::error::Error>> {
        self.call(json!({"op": "legacy_db", "file": base64(file)}))
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.exe);
    }
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(TABLE[usize::from(a >> 2)]));
        out.push(char::from(TABLE[usize::from((a & 3) << 4 | b >> 4)]));
        out.push(if chunk.len() > 1 {
            char::from(TABLE[usize::from((b & 15) << 2 | c >> 6)])
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            char::from(TABLE[usize::from(c & 63)])
        } else {
            '='
        });
    }

    out
}

fn temp_file() -> PathBuf {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    std::env::temp_dir().join(format!(
        "agh-dhcp-db-{}-{}",
        std::process::id(),
        COUNT.fetch_add(1, Ordering::Relaxed)
    ))
}

#[test]
fn leases_json_reads_and_writes_across_go_boundary() -> Result<(), Box<dyn std::error::Error>> {
    let raw = br#"{"version":1,"leases":[{"expires":"2099-01-02T03:04:05.123456789Z","ip":"192.0.2.101","hostname":"alpha","mac":"02:00:00:00:00:01","static":false},{"expires":"","ip":"192.0.2.120","hostname":"printer","mac":"02:00:00:00:00:02","static":true}]}"#;
    let path = temp_file();
    std::fs::write(&path, raw)?;

    let leases = LeaseDb::load(&path)?;
    assert_eq!(leases.len(), 2);
    assert_eq!(leases[0].ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 101)));
    assert_eq!(leases[0].hostname, "alpha");
    assert_eq!(leases[0].mac, [2, 0, 0, 0, 0, 1]);
    assert_eq!(
        leases[0].expiry.to_rfc3339_nano(),
        "2099-01-02T03:04:05.123456789Z"
    );
    assert!(leases[1].is_static);

    let mut go = Oracle::start()?;
    assert_eq!(
        go.legacy_db(raw)?,
        json!([
        {"IP":"192.0.2.101","Expiry":"2099-01-02T03:04:05.123456789Z","Hostname":"alpha","HWAddr":"AgAAAAAB","IsStatic":false},
            {"IP":"192.0.2.120","Expiry":"0001-01-01T00:00:00Z","Hostname":"printer","HWAddr":"AgAAAAAC","IsStatic":true}
        ])
    );

    let reversed = [leases[1].clone(), leases[0].clone()];
    LeaseDb::store(&path, &reversed)?;
    let stored = std::fs::read(&path)?;
    let stored_text = std::str::from_utf8(&stored)?;
    assert!(stored_text.contains("\"expires\":\"2099-01-02T03:04:05Z\""));
    let alpha = stored_text
        .find("\"hostname\":\"alpha\"")
        .ok_or_else(|| std::io::Error::other("alpha lease missing from stored file"))?;
    let printer = stored_text
        .find("\"hostname\":\"printer\"")
        .ok_or_else(|| std::io::Error::other("printer lease missing from stored file"))?;
    assert!(alpha < printer);
    assert_eq!(
        go.legacy_db(&stored)?,
        json!([
        {"IP":"192.0.2.101","Expiry":"2099-01-02T03:04:05Z","Hostname":"alpha","HWAddr":"AgAAAAAB","IsStatic":false},
            {"IP":"192.0.2.120","Expiry":"0001-01-01T00:00:00Z","Hostname":"printer","HWAddr":"AgAAAAAC","IsStatic":true}
        ])
    );
    let _ = std::fs::remove_file(path);

    Ok(())
}

#[test]
fn invalid_lease_rows_are_skipped_like_go() -> Result<(), Box<dyn std::error::Error>> {
    let raw = br#"{"version":1,"leases":[{"expires":"","ip":"192.0.2.100","hostname":"badmac","mac":"x","static":true},{"expires":"x","ip":"192.0.2.101","hostname":"badtime","mac":"02:00:00:00:00:01","static":false},{"expires":"2099-01-02T03:04:05Z","ip":"192.0.2.102","hostname":"valid","mac":"02:00:00:00:00:02","static":false}]}"#;
    let path = temp_file();
    std::fs::write(&path, raw)?;
    let leases = LeaseDb::load(&path)?;
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].hostname, "valid");

    let mut go = Oracle::start()?;
    assert_eq!(
        go.legacy_db(raw)?,
        json!([
            {"IP":"192.0.2.102","Expiry":"2099-01-02T03:04:05Z","Hostname":"valid","HWAddr":"AgAAAAAC","IsStatic":false}
        ])
    );
    let _ = std::fs::remove_file(path);

    Ok(())
}

#[test]
fn legacy_database_envelope_edges_match_go() -> Result<(), Box<dyn std::error::Error>> {
    let path = temp_file();
    let _ = std::fs::remove_file(&path);
    let mut go = Oracle::start()?;

    assert_eq!(go.call(json!({"op": "legacy_db"}))?, json!([]));
    assert!(LeaseDb::load(&path)?.is_empty());

    for raw in [
        br#"{}"#.as_slice(),
        br#"{"version":999}"#.as_slice(),
        b"null".as_slice(),
    ] {
        std::fs::write(&path, raw)?;
        assert_eq!(go.legacy_db(raw)?, json!([]));
        assert!(LeaseDb::load(&path)?.is_empty());
    }

    let invalid_rows = br#"{"version":1,"leases":[{"expires":"","ip":"192.0.2.101","hostname":"valid-static","mac":"02:00:00:00:00:01","static":true},{"expires":"","ip":"192.0.2.102","hostname":"invalid-mac","mac":"not-a-mac","static":true},{"expires":"not-an-expiry","ip":"192.0.2.103","hostname":"invalid-expiry","mac":"02:00:00:00:00:03","static":false}]}"#;
    std::fs::write(&path, invalid_rows)?;
    let leases = LeaseDb::load(&path)?;
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 101)));
    assert_eq!(leases[0].hostname, "valid-static");
    assert_eq!(leases[0].mac, [2, 0, 0, 0, 0, 1]);
    assert!(leases[0].is_static);
    assert_eq!(
        go.legacy_db(invalid_rows)?,
        json!([{"IP":"192.0.2.101","Expiry":"0001-01-01T00:00:00Z","Hostname":"valid-static","HWAddr":"AgAAAAAB","IsStatic":true}])
    );

    for raw in [b"[]".as_slice(), br#"{"version":"1"}"#.as_slice()] {
        let response = go.call_envelope(json!({"op": "legacy_db", "file": base64(raw)}))?;
        assert!(
            response["err"]
                .as_str()
                .is_some_and(|error| error.contains("decoding db"))
        );
        std::fs::write(&path, raw)?;
        assert!(LeaseDb::load(&path).is_err());
    }

    let _ = std::fs::remove_file(path);
    Ok(())
}

#[test]
fn missing_database_is_empty_and_uncommitted_dynamic_leases_are_not_written()
-> Result<(), Box<dyn std::error::Error>> {
    let path = temp_file();
    let _ = std::fs::remove_file(&path);
    assert!(LeaseDb::load(&path)?.is_empty());

    let uncommitted = Lease {
        zone: String::new(),
        expiry: Time::default(),
        hostname: "offered-only".to_owned(),
        ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 100)),
        is_static: false,
        mac: vec![2, 0, 0, 0, 0, 1],
    };
    LeaseDb::store(&path, &[uncommitted])?;
    let stored = std::fs::read(&path)?;
    assert_eq!(stored, br#"{"version":1,"leases":[]}"#);

    let mut go = Oracle::start()?;
    assert_eq!(go.legacy_db(&stored)?, json!([]));
    let _ = std::fs::remove_file(path);

    Ok(())
}

#[test]
fn legacy_v4_discover_reply_matches_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let packet = v4_discover_packet([2, 0, 0, 0, 0, 1]);
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let config = LegacyV4Config {
        gateway_ip: Ipv4Addr::new(192, 0, 2, 1),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        range_start: Ipv4Addr::new(192, 0, 2, 100),
        range_end: Ipv4Addr::new(192, 0, 2, 200),
        server_ip: Ipv4Addr::new(192, 0, 2, 2),
        lease_duration_seconds: 86_400,
        options: Vec::new(),
    };
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP reply"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_selecting_request_reply_matches_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 1];
    let discover = v4_discover_packet(mac);
    let request = v4_selecting_request_packet(mac, Ipv4Addr::new(192, 0, 2, 100));
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "steps": [
            {"op": "v4", "packet": base64(&discover)},
            {"op": "v4", "packet": base64(&request)}
        ]
    }))?;
    let expected = response[1]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let config = LegacyV4Config {
        gateway_ip: Ipv4Addr::new(192, 0, 2, 1),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        range_start: Ipv4Addr::new(192, 0, 2, 100),
        range_end: Ipv4Addr::new(192, 0, 2, 200),
        server_ip: Ipv4Addr::new(192, 0, 2, 2),
        lease_duration_seconds: 86_400,
        options: Vec::new(),
    };
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    let now = Time::from_unix_nanos(946_684_800_000_000_000);
    assert!(server.handle_packet(&discover, now)?.is_some());
    let got = server
        .handle_packet(&request, now)?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP reply"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_full_pool_nak_matches_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let packets = [
        v4_discover_packet([2, 0, 0, 0, 0, 1]),
        v4_selecting_request_packet([2, 0, 0, 0, 0, 1], Ipv4Addr::new(192, 0, 2, 100)),
        v4_discover_packet([2, 0, 0, 0, 0, 2]),
        v4_selecting_request_packet([2, 0, 0, 0, 0, 2], Ipv4Addr::new(192, 0, 2, 101)),
        v4_discover_packet([2, 0, 0, 0, 0, 3]),
    ];
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.101"
        },
        "steps": packets.iter().map(|packet| json!({"op": "v4", "packet": base64(packet)})).collect::<Vec<_>>()
    }))?;
    let expected = response[4]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let config = LegacyV4Config {
        gateway_ip: Ipv4Addr::new(192, 0, 2, 1),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        range_start: Ipv4Addr::new(192, 0, 2, 100),
        range_end: Ipv4Addr::new(192, 0, 2, 101),
        server_ip: Ipv4Addr::new(192, 0, 2, 2),
        lease_duration_seconds: 86_400,
        options: Vec::new(),
    };
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    let now = Time::from_unix_nanos(946_684_800_000_000_000);
    let got = packets
        .iter()
        .map(|packet| server.handle_packet(packet, now))
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .nth(4)
        .flatten()
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP NAK"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_decline_reallocates_and_acks_like_go() -> Result<(), Box<dyn std::error::Error>> {
    let packet = v4_decline_packet([2, 0, 0, 0, 0, 1], Ipv4Addr::new(192, 0, 2, 120));
    let file = br#"{"version":1,"leases":[{"expires":"2030-01-01T00:00:00Z","ip":"192.0.2.120","hostname":"dyn","mac":"02:00:00:00:00:01","static":false},{"expires":"","ip":"192.0.2.10","hostname":"stat","mac":"02:00:00:00:00:02","static":true}]}"#;
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "file": base64(file),
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let active = Time::parse_rfc3339(b"2030-01-01T00:00:00Z")?;
    let leases = vec![
        test_lease(
            Ipv4Addr::new(192, 0, 2, 120),
            "dyn",
            vec![2, 0, 0, 0, 0, 1],
            active,
            false,
        ),
        test_lease(
            Ipv4Addr::new(192, 0, 2, 10),
            "stat",
            vec![2, 0, 0, 0, 0, 2],
            Time::default(),
            true,
        ),
    ];
    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, leases)?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP ACK"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_static_release_naks_like_go() -> Result<(), Box<dyn std::error::Error>> {
    let packet = v4_release_packet([2, 0, 0, 0, 0, 2], Ipv4Addr::new(192, 0, 2, 10));
    let file = br#"{"version":1,"leases":[{"expires":"","ip":"192.0.2.10","hostname":"stat","mac":"02:00:00:00:00:02","static":true}]}"#;
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "file": base64(file),
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let lease = test_lease(
        Ipv4Addr::new(192, 0, 2, 10),
        "stat",
        vec![2, 0, 0, 0, 0, 2],
        Time::default(),
        true,
    );
    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, vec![lease])?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP NAK"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_static_request_fqdn_matches_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 2];
    let packet = v4_selecting_request_packet(mac, Ipv4Addr::new(192, 0, 2, 10));
    let file = br#"{"version":1,"leases":[{"expires":"","ip":"192.0.2.10","hostname":"printer","mac":"02:00:00:00:00:02","static":true}]}"#;
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "file": base64(file),
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let lease = test_lease(
        Ipv4Addr::new(192, 0, 2, 10),
        "printer",
        mac.to_vec(),
        Time::default(),
        true,
    );
    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, vec![lease])?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP ACK"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_static_discover_offer_matches_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 2];
    let packet = v4_discover_with_prl(mac, &[1, 3, 6]);
    let file = br#"{"version":1,"leases":[{"expires":"","ip":"192.0.2.10","hostname":"printer","mac":"02:00:00:00:00:02","static":true}]}"#;
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "file": base64(file),
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no DHCP OFFER"))?;

    let lease = test_lease(
        Ipv4Addr::new(192, 0, 2, 10),
        "printer",
        mac.to_vec(),
        Time::default(),
        true,
    );
    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, vec![lease])?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP OFFER"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_unknown_decline_has_no_message_type_like_go() -> Result<(), Box<dyn std::error::Error>>
{
    let packet = v4_decline_packet([2, 0, 0, 0, 0, 9], Ipv4Addr::new(192, 0, 2, 109));
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP reply"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_unknown_release_acks_like_go() -> Result<(), Box<dyn std::error::Error>> {
    let packet = v4_release_packet([2, 0, 0, 0, 0, 9], Ipv4Addr::new(192, 0, 2, 109));
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP ACK"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_release_frees_dynamic_ip_for_next_discover_like_go()
-> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 1];
    let ip = Ipv4Addr::new(192, 0, 2, 120);
    let mut release = v4_release_packet(mac, ip);
    release = insert_v4_option(release, 54, &[192, 0, 2, 2])?;
    let discover = v4_discover_packet(mac);
    let file = br#"{"version":1,"leases":[{"expires":"2030-01-01T00:00:00Z","ip":"192.0.2.120","hostname":"dyn","mac":"02:00:00:00:00:01","static":false}]}"#;

    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "file": base64(file),
        "steps": [
            {"op": "v4", "packet": base64(&release)},
            {"op": "v4", "packet": base64(&discover)}
        ]
    }))?;
    let expected = response
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no step results"))?
        .iter()
        .map(|step| {
            step["writes"]
                .as_array()
                .and_then(|writes| writes.iter().find(|write| write["conn"] == "udp"))
                .and_then(|write| write["payload"].as_str())
                .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(expected.len(), 2);

    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let lease = test_lease(
        ip,
        "dyn",
        mac.to_vec(),
        Time::from_unix_nanos(1_893_456_000_000_000_000),
        false,
    );
    let mut server = LegacyV4Server::new(config, vec![lease])?;
    let now = Time::from_unix_nanos(946_684_800_000_000_000);
    let release_reply = server
        .handle_packet(&release, now)?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCPRELEASE reply"))?;
    assert_eq!(base64(&release_reply), expected[0]);
    let offer = server
        .handle_packet(&discover, now)?
        .ok_or_else(|| std::io::Error::other("Rust server returned no rediscovery OFFER"))?;
    assert_eq!(base64(&offer), expected[1]);

    Ok(())
}

#[test]
fn legacy_v4_parameter_request_list_matches_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let packet = v4_discover_with_prl([2, 0, 0, 0, 0, 1], &[1, 3, 6, 22, 23]);
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP OFFER"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_all_implicit_options_match_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let packet = v4_discover_with_prl(
        [2, 0, 0, 0, 0, 1],
        &[
            1, 3, 6, 19, 20, 22, 23, 24, 25, 27, 28, 29, 30, 31, 32, 34, 35, 36, 37, 38, 39,
        ],
    );
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no DHCP OFFER"))?;

    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP OFFER"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_repeated_option_priorities_match_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    for options in [["3 ip 192.0.2.9", "3 del"], ["3 del", "3 ip 192.0.2.9"]] {
        let packet = v4_discover_with_prl([2, 0, 0, 0, 0, 1], &[3]);
        let mut go = Oracle::start()?;
        let response = go.call(json!({
            "op": "legacy",
            "config": {
                "gateway_ip": "192.0.2.1",
                "subnet_mask": "255.255.255.0",
                "range_start": "192.0.2.100",
                "range_end": "192.0.2.200",
                "options": options
            },
            "steps": [{"op": "v4", "packet": base64(&packet)}]
        }))?;
        let expected = response[0]["writes"]
            .as_array()
            .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
            .iter()
            .find(|write| write["conn"] == "udp")
            .and_then(|write| write["payload"].as_str())
            .ok_or_else(|| std::io::Error::other("Go oracle returned no DHCP OFFER"))?;

        let mut config =
            legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
        config.options = options.into_iter().map(str::to_owned).collect();
        let mut server = LegacyV4Server::new(config, Vec::new())?;
        let got = server
            .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
            .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP OFFER"))?;
        assert_eq!(base64(&got), expected);
    }

    Ok(())
}

#[test]
fn legacy_v4_hostname_dots_and_hyphens_match_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 1];
    let discover = v4_discover_packet(mac);
    let request = insert_v4_option(
        v4_selecting_request_packet(mac, Ipv4Addr::new(192, 0, 2, 100)),
        12,
        b"MY--Printer.Example",
    )?;
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "steps": [
            {"op": "v4", "packet": base64(&discover)},
            {"op": "v4", "packet": base64(&request)}
        ]
    }))?;
    let expected = response[1]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no DHCP ACK"))?;

    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    assert!(
        server
            .handle_packet(&discover, Time::from_unix_nanos(946_684_800_000_000_000))?
            .is_some()
    );
    let got = server
        .handle_packet(&request, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP ACK"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_reply_clears_unused_bootp_fields_like_go() -> Result<(), Box<dyn std::error::Error>> {
    let mut packet = v4_discover_packet([2, 0, 0, 0, 0, 1]);
    packet[8..10].copy_from_slice(&[0x12, 0x34]);
    packet[20..24].copy_from_slice(&[198, 51, 100, 7]);
    packet[34..44].fill(0xa5);
    packet[44..236].fill(0x5a);

    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no DHCP OFFER"))?;

    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP OFFER"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_short_packet_is_parse_error_like_go() -> Result<(), Box<dyn std::error::Error>> {
    let packet = vec![0; 100];
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    assert_eq!(response[0]["outcome"], "parse_error");

    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    assert!(
        server
            .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))
            .is_err()
    );

    Ok(())
}

#[test]
fn legacy_v4_explicit_options_match_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let packet = v4_discover_with_prl([2, 0, 0, 0, 0, 1], &[1, 3]);
    let options = [
        "6 ips 192.0.2.53,192.0.2.54",
        "15 text example.test",
        "3 del",
        "26 u16 1400",
        "43 hex 0102",
        "19 bool true",
        "23 u8 42",
        "35 dur 1m",
        "28 ip 192.0.2.255",
        "bad option",
    ];
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200",
            "options": options
        },
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let mut config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    config.options = options.into_iter().map(str::to_owned).collect();
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP OFFER"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_dynamic_discover_options_match_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let packet = v4_discover_with_prl([2, 0, 0, 0, 0, 1], &[81, 82]);
    let options = ["81 hex 303132", "82 ip 1.2.3.4"];
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200",
            "options": options
        },
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no DHCP OFFER"))?;

    let mut config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    config.options = options.into_iter().map(str::to_owned).collect();
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP OFFER"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_composite_duration_option_matches_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let packet = v4_discover_with_prl([2, 0, 0, 0, 0, 1], &[42]);
    let options = ["42 dur 2h5s"];
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200",
            "options": options
        },
        "steps": [{"op": "v4", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no DHCP OFFER"))?;

    let mut config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    config.options = options.into_iter().map(str::to_owned).collect();
    let mut server = LegacyV4Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP OFFER"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_solicit_reply_matches_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 1];
    let packet = v6_solicit_packet(mac);
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "steps": [{"op": "v6", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let server_id = vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff];
    let config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id,
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let mut server = LegacyV6Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCPv6 ADVERTISE"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_solicit_with_valid_duid_llt_matches_go_wire() -> Result<(), Box<dyn std::error::Error>>
{
    let mac = [2, 0, 0, 0, 0, 1];
    let client_duid = [
        0, 1, 0, 1, // DUID-LLT, Ethernet
        0, 0, 0, 0, // time
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
    ];
    let mut packet = vec![1, 1, 2, 3];
    packet.extend_from_slice(&[0, 1, 0, client_duid.len() as u8]);
    packet.extend_from_slice(&client_duid);
    packet.extend_from_slice(&[0, 3, 0, 12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);

    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "steps": [{"op": "v6", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no DHCPv6 reply"))?;

    let config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id: vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff],
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let mut server = LegacyV6Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCPv6 ADVERTISE"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_solicit_without_ia_uses_go_default_iaid() -> Result<(), Box<dyn std::error::Error>> {
    let client_duid = [
        0, 1, 0, 1, // DUID-LLT, Ethernet
        0, 0, 0, 0, // time
        2, 0, 0, 0, 0, 1,
    ];
    let mut packet = vec![1, 1, 2, 3];
    packet.extend_from_slice(&[0, 1, 0, client_duid.len() as u8]);
    packet.extend_from_slice(&client_duid);

    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "steps": [{"op": "v6", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no DHCPv6 ADVERTISE"))?;

    let config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id: vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff],
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let mut server = LegacyV6Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCPv6 ADVERTISE"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_short_packet_is_parse_error_like_go() -> Result<(), Box<dyn std::error::Error>> {
    let packet = vec![1, 2, 3];
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "steps": [{"op": "v6", "packet": base64(&packet)}]
    }))?;
    assert_eq!(response[0]["outcome"], "parse_error");

    let config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id: vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff],
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let mut server = LegacyV6Server::new(config, Vec::new())?;
    assert!(
        server
            .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))
            .is_err()
    );

    Ok(())
}

#[test]
fn legacy_v6_malformed_options_are_parse_errors_like_go() -> Result<(), Box<dyn std::error::Error>>
{
    let client_duid = [0, 1, 0, 1, 0, 0, 0, 0, 2, 0, 0, 0, 0, 1];
    let mut truncated_ia = vec![1, 1, 2, 3];
    truncated_ia.extend_from_slice(&[0, 1, 0, client_duid.len() as u8]);
    truncated_ia.extend_from_slice(&client_duid);
    truncated_ia.extend_from_slice(&[0, 3, 0, 11]);
    truncated_ia.extend_from_slice(&[0; 11]);

    let mut odd_oro = vec![1, 1, 2, 3];
    odd_oro.extend_from_slice(&[0, 1, 0, client_duid.len() as u8]);
    odd_oro.extend_from_slice(&client_duid);
    odd_oro.extend_from_slice(&[0, 6, 0, 1, 23]);

    let mut malformed_nested_ia_address = vec![1, 1, 2, 3];
    malformed_nested_ia_address.extend_from_slice(&[0, 1, 0, client_duid.len() as u8]);
    malformed_nested_ia_address.extend_from_slice(&client_duid);
    malformed_nested_ia_address.extend_from_slice(&[0, 3, 0, 41]);
    malformed_nested_ia_address.extend_from_slice(&[0; 12]);
    malformed_nested_ia_address.extend_from_slice(&[0, 5, 0, 25]);
    malformed_nested_ia_address.extend_from_slice(&[0; 25]);

    let make_packet = |code: u16, data: &[u8]| {
        let mut packet = vec![1, 1, 2, 3];
        packet.extend_from_slice(&code.to_be_bytes());
        packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
        packet.extend_from_slice(data);
        packet
    };
    let malformed_fixed_options = [
        make_packet(5, &[0; 23]),
        make_packet(4, &[0; 3]),
        make_packet(25, &[0; 11]),
        make_packet(26, &[0; 24]),
        make_packet(7, &[]),
        make_packet(8, &[0]),
        make_packet(13, &[0]),
        make_packet(23, &[0]),
    ];
    let mut malformed_packets = vec![truncated_ia, odd_oro, malformed_nested_ia_address];
    malformed_packets.extend(malformed_fixed_options);

    let mut go = Oracle::start()?;
    for packet in malformed_packets {
        let response = go.call(json!({
            "op": "legacy",
            "config": {
                "range_start_v6": "2001:db8::100",
                "lease_duration": 86400
            },
            "steps": [{"op": "v6", "packet": base64(&packet)}]
        }))?;
        assert_eq!(response[0]["outcome"], "parse_error");

        let config = LegacyV6Config {
            range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
            lease_duration_seconds: 86_400,
            server_id: vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff],
            dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
        };
        let mut server = LegacyV6Server::new(config, Vec::new())?;
        assert!(
            server
                .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))
                .is_err()
        );
    }

    Ok(())
}

#[test]
fn legacy_v6_unsupported_duid_still_gets_outer_reply_like_go()
-> Result<(), Box<dyn std::error::Error>> {
    let mut packet = vec![1, 1, 2, 3];
    let client_duid = [0, 2, 0, 0, 0, 1, b'A'];
    packet.extend_from_slice(&[0, 1, 0, client_duid.len() as u8]);
    packet.extend_from_slice(&client_duid);

    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "steps": [{"op": "v6", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no DHCPv6 ADVERTISE"))?;

    let config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id: vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff],
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let mut server = LegacyV6Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCPv6 ADVERTISE"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_malformed_duids_are_parse_errors_like_go() -> Result<(), Box<dyn std::error::Error>> {
    let mut short_uuid = vec![0, 4];
    short_uuid.extend_from_slice(&[0; 15]);
    let malformed_duids = [
        vec![],
        vec![0],
        vec![0, 1, 0, 1, 0, 0, 0],
        vec![0, 2, 0, 0, 0],
        vec![0, 3, 0],
        short_uuid,
    ];

    let mut go = Oracle::start()?;
    for duid in malformed_duids {
        let mut packet = vec![1, 1, 2, 3];
        packet.extend_from_slice(&[0, 1, (duid.len() >> 8) as u8, duid.len() as u8]);
        packet.extend_from_slice(&duid);
        let response = go.call(json!({
            "op": "legacy",
            "config": {
                "range_start_v6": "2001:db8::100",
                "lease_duration": 86400
            },
            "steps": [{"op": "v6", "packet": base64(&packet)}]
        }))?;
        assert_eq!(response[0]["outcome"], "parse_error");

        let config = LegacyV6Config {
            range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
            lease_duration_seconds: 86_400,
            server_id: vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff],
            dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
        };
        let mut server = LegacyV6Server::new(config, Vec::new())?;
        assert!(
            server
                .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))
                .is_err()
        );
    }

    Ok(())
}

#[test]
fn legacy_v6_rapid_commit_echo_matches_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let packet = {
        let mut packet = v6_solicit_packet([2, 0, 0, 0, 0, 1]);
        packet.extend_from_slice(&[0, 14, 0, 0]);
        packet
    };
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "steps": [{"op": "v6", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no rapid-commit REPLY"))?;

    let config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id: vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff],
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let mut server = LegacyV6Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no rapid-commit REPLY"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_request_with_dns_matches_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 1];
    let solicit = v6_solicit_packet(mac);
    let server_id = vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff];
    let request = v6_request_packet(
        mac,
        &server_id,
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
    );
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "steps": [
            {"op": "v6", "packet": base64(&solicit)},
            {"op": "v6", "packet": base64(&request)}
        ]
    }))?;
    let expected = response[1]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id,
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let mut server = LegacyV6Server::new(config, Vec::new())?;
    let now = Time::from_unix_nanos(946_684_800_000_000_000);
    assert!(server.handle_packet(&solicit, now)?.is_some());
    let got = server
        .handle_packet(&request, now)?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCPv6 REPLY"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_release_reply_matches_go_wire() -> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 1];
    let solicit = v6_solicit_packet(mac);
    let server_id = vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff];
    let mut release = v6_request_packet(
        mac,
        &server_id,
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
    );
    release[0] = 8;
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "steps": [
            {"op": "v6", "packet": base64(&solicit)},
            {"op": "v6", "packet": base64(&release)}
        ]
    }))?;
    let expected = response[1]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id,
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let mut server = LegacyV6Server::new(config, Vec::new())?;
    let now = Time::from_unix_nanos(946_684_800_000_000_000);
    assert!(server.handle_packet(&solicit, now)?.is_some());
    let got = server
        .handle_packet(&release, now)?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCPv6 REPLY"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_renewal_and_server_id_policy_match_go() -> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 1];
    let server_id = vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff];
    let wrong_server_id = vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0x7f];
    let ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100);
    let static_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 5);
    let mut go = Oracle::start()?;
    let config = json!({
        "range_start_v6": "2001:db8::100",
        "lease_duration": 86400
    });

    for message_type in [3, 5, 6, 8, 9] {
        let mut packet = v6_request_packet(mac, &wrong_server_id, ip);
        packet[0] = message_type;
        let response = go.call(json!({
            "op": "legacy",
            "config": config.clone(),
            "steps": [{"op": "v6", "packet": base64(&packet)}]
        }))?;
        assert_eq!(response[0]["outcome"], "silent");

        let rust_config = LegacyV6Config {
            range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
            lease_duration_seconds: 86_400,
            server_id: server_id.clone(),
            dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
        };
        let mut server = LegacyV6Server::new(rust_config, Vec::new())?;
        assert!(
            server
                .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
                .is_none()
        );
    }

    let mut renew = v6_request_packet(mac, &server_id, static_ip);
    renew[0] = 5;
    let file = br#"{"version":1,"leases":[{"expires":"","ip":"2001:db8::5","hostname":"static-v6","mac":"02:00:00:00:00:01","static":true}]}"#;
    let response = go.call(json!({
        "op": "legacy",
        "config": config.clone(),
        "file": base64(file),
        "steps": [{"op": "v6", "packet": base64(&renew)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no write list"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no static renewal reply"))?;

    let rust_config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id: server_id.clone(),
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let static_lease = Lease {
        zone: String::new(),
        ip: IpAddr::V6(static_ip),
        expiry: Time::default(),
        hostname: "static-v6".to_owned(),
        mac: mac.to_vec(),
        is_static: true,
    };
    let mut server = LegacyV6Server::new(rust_config, vec![static_lease])?;
    let got = server
        .handle_packet(&renew, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no static renewal reply"))?;
    assert_eq!(base64(&got), expected);

    let mut dynamic_renew = v6_request_packet(mac, &server_id, ip);
    dynamic_renew[0] = 5;
    let dynamic_file = br#"{"version":1,"leases":[{"expires":"1999-12-31T00:00:00Z","ip":"2001:db8::100","hostname":"dynamic-v6","mac":"02:00:00:00:00:01","static":false}]}"#;
    let response = go.call(json!({
        "op": "legacy",
        "config": config,
        "file": base64(dynamic_file),
        "steps": [{"op": "v6", "packet": base64(&dynamic_renew)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no write list"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no dynamic renewal reply"))?;

    let rust_config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id: vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff],
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let dynamic_lease = Lease {
        zone: String::new(),
        ip: IpAddr::V6(ip),
        expiry: Time::from_unix_nanos(946_598_399_000_000_000),
        hostname: "dynamic-v6".to_owned(),
        mac: mac.to_vec(),
        is_static: false,
    };
    let mut server = LegacyV6Server::new(rust_config, vec![dynamic_lease])?;
    let got = server
        .handle_packet(
            &dynamic_renew,
            Time::from_unix_nanos(946_684_800_000_000_000),
        )?
        .ok_or_else(|| std::io::Error::other("Rust server returned no dynamic renewal reply"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_confirm_with_expired_dynamic_lease_matches_go_wire()
-> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 1];
    let ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100);
    let packet = v6_confirm_packet(mac, ip);
    let server_id = vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff];
    let file = br#"{"version":1,"leases":[{"expires":"1999-12-31T00:00:00Z","ip":"2001:db8::100","hostname":"expired-v6","mac":"02:00:00:00:00:01","static":false}]}"#;

    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "file": base64(file),
        "steps": [{"op": "v6", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no write list"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| {
            std::io::Error::other("Go oracle returned no expired-lease confirm reply")
        })?;

    let config = LegacyV6Config {
        range_start: ip,
        lease_duration_seconds: 86_400,
        server_id,
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let lease = Lease {
        zone: String::new(),
        ip: IpAddr::V6(ip),
        expiry: Time::from_unix_nanos(946_598_400_000_000_000),
        hostname: "expired-v6".to_owned(),
        mac: mac.to_vec(),
        is_static: false,
    };
    let mut server = LegacyV6Server::new(config, vec![lease])?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no confirm reply"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_confirm_with_half_second_expired_lease_matches_go_wire()
-> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 1];
    let ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100);
    let packet = v6_confirm_packet(mac, ip);
    let server_id = vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff];
    let file = br#"{"version":1,"leases":[{"expires":"1999-12-31T23:59:59.5Z","ip":"2001:db8::100","hostname":"expired-v6","mac":"02:00:00:00:00:01","static":false}]}"#;

    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "file": base64(file),
        "steps": [{"op": "v6", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no write list"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no half-second confirm reply"))?;

    let config = LegacyV6Config {
        range_start: ip,
        lease_duration_seconds: 86_400,
        server_id,
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let lease = Lease {
        zone: String::new(),
        ip: IpAddr::V6(ip),
        expiry: Time::from_unix_nanos(946_684_799_500_000_000),
        hostname: "expired-v6".to_owned(),
        mac: mac.to_vec(),
        is_static: false,
    };
    let mut server = LegacyV6Server::new(config, vec![lease])?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| {
            std::io::Error::other("Rust server returned no half-second confirm reply")
        })?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_confirm_without_lease_returns_empty_reply_like_go()
-> Result<(), Box<dyn std::error::Error>> {
    let packet = v6_confirm_packet(
        [2, 0, 0, 0, 0, 1],
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
    );
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "steps": [{"op": "v6", "packet": base64(&packet)}]
    }))?;
    let expected = response[0]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no write list"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no empty confirm reply"))?;

    let config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id: vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff],
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let mut server = LegacyV6Server::new(config, Vec::new())?;
    let got = server
        .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no empty confirm reply"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v6_confirm_with_server_id_is_silent_like_go() -> Result<(), Box<dyn std::error::Error>> {
    let server_id = [0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff];
    let mut packet = v6_confirm_packet(
        [2, 0, 0, 0, 0, 1],
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
    );
    packet.extend_from_slice(&[0, 2, 0, server_id.len() as u8]);
    packet.extend_from_slice(&server_id);

    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "steps": [{"op": "v6", "packet": base64(&packet)}]
    }))?;
    assert_eq!(response[0]["outcome"], "silent");

    let config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id: server_id.to_vec(),
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let mut server = LegacyV6Server::new(config, Vec::new())?;
    assert!(
        server
            .handle_packet(&packet, Time::from_unix_nanos(946_684_800_000_000_000))?
            .is_none()
    );

    Ok(())
}

#[test]
fn legacy_v6_request_with_mismatched_ia_is_ignored_like_go()
-> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 1];
    let solicit = v6_solicit_packet(mac);
    let server_id = vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff];
    let request = v6_request_packet(
        mac,
        &server_id,
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x101),
    );
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "range_start_v6": "2001:db8::100",
            "lease_duration": 86400
        },
        "steps": [
            {"op": "v6", "packet": base64(&solicit)},
            {"op": "v6", "packet": base64(&request)}
        ]
    }))?;
    let expected = response[1]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let config = LegacyV6Config {
        range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
        lease_duration_seconds: 86_400,
        server_id,
        dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
    };
    let mut server = LegacyV6Server::new(config, Vec::new())?;
    let now = Time::from_unix_nanos(946_684_800_000_000_000);
    assert!(server.handle_packet(&solicit, now)?.is_some());
    let got = server
        .handle_packet(&request, now)?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCPv6 REPLY"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn legacy_v4_release_with_wrong_ciaddr_preserves_lease_like_go()
-> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 0, 0, 0, 0, 1];
    let release = v4_release_packet(mac, Ipv4Addr::UNSPECIFIED);
    let discover = v4_discover_packet([2, 0, 0, 0, 0, 3]);
    let file = br#"{"version":1,"leases":[{"expires":"2030-01-01T00:00:00Z","ip":"192.0.2.100","hostname":"dyn","mac":"02:00:00:00:00:01","static":false}]}"#;
    let mut go = Oracle::start()?;
    let response = go.call(json!({
        "op": "legacy",
        "config": {
            "gateway_ip": "192.0.2.1",
            "subnet_mask": "255.255.255.0",
            "range_start": "192.0.2.100",
            "range_end": "192.0.2.200"
        },
        "file": base64(file),
        "steps": [
            {"op": "v4", "packet": base64(&release)},
            {"op": "v4", "packet": base64(&discover)}
        ]
    }))?;
    let expected = response[1]["writes"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("Go oracle returned no writes"))?
        .iter()
        .find(|write| write["conn"] == "udp")
        .and_then(|write| write["payload"].as_str())
        .ok_or_else(|| std::io::Error::other("Go oracle returned no UDP reply"))?;

    let lease = test_lease(
        Ipv4Addr::new(192, 0, 2, 100),
        "dyn",
        mac.to_vec(),
        Time::parse_rfc3339(b"2030-01-01T00:00:00Z")?,
        false,
    );
    let config = legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
    let mut server = LegacyV4Server::new(config, vec![lease])?;
    assert!(
        server
            .handle_packet(&release, Time::from_unix_nanos(946_684_800_000_000_000))?
            .is_some()
    );
    let got = server
        .handle_packet(&discover, Time::from_unix_nanos(946_684_800_000_000_000))?
        .ok_or_else(|| std::io::Error::other("Rust server returned no DHCP OFFER"))?;
    assert_eq!(base64(&got), expected);

    Ok(())
}

#[test]
fn differential_legacy_packet_parsers_match_go() -> Result<(), Box<dyn std::error::Error>> {
    let seconds = std::env::var("AGH_FUZZ_SECS").map_or(Ok(4), |value| value.parse())?;
    let seed = std::env::var("AGH_FUZZ_SEED")
        .map_or(Ok(0x6d2b_79f5_aa31_902d_u64), |value| value.parse())?;
    let mut rng = seed.max(1);
    let started = Instant::now();
    let deadline = started + Duration::from_secs(seconds);
    let mut oracle = Oracle::start()?;
    let mut cases = 0_u64;

    while Instant::now() < deadline {
        let ipv6 = cases % 2 == 1;
        let mac = [2, 0, 0, 0, 0, cases as u8];
        let packet = fuzz_packet(&mut rng, cases, ipv6, mac);
        let (op, config) = if ipv6 {
            (
                "v6",
                json!({
                    "range_start_v6": "2001:db8::100",
                    "lease_duration": 86400
                }),
            )
        } else {
            (
                "v4",
                json!({
                    "gateway_ip": "192.0.2.1",
                    "subnet_mask": "255.255.255.0",
                    "range_start": "192.0.2.100",
                    "range_end": "192.0.2.200"
                }),
            )
        };
        let response = oracle.call(json!({
            "op": "legacy",
            "config": config,
            "steps": [{"op": op, "packet": base64(&packet)}]
        }))?;
        let step = &response[0];
        let outcome = step["outcome"].as_str().unwrap_or_default();
        let expected = step["writes"]
            .as_array()
            .and_then(|writes| writes.iter().find(|write| write["conn"] == "udp"))
            .and_then(|write| write["payload"].as_str());
        let now = Time::from_unix_nanos(946_684_800_000_000_000);
        let actual = if ipv6 {
            let server_id = vec![0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff];
            let config = LegacyV6Config {
                range_start: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
                lease_duration_seconds: 86_400,
                server_id,
                dns_server: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
            };
            LegacyV6Server::new(config, Vec::new())?.handle_packet(&packet, now)
        } else {
            let config =
                legacy_v4_config(Ipv4Addr::new(192, 0, 2, 100), Ipv4Addr::new(192, 0, 2, 200));
            LegacyV4Server::new(config, Vec::new())?.handle_packet(&packet, now)
        };

        if outcome == "panic" {
            panic!(
                "Go oracle panicked while parsing: case={cases}, ipv6={ipv6}, packet={}",
                base64(&packet)
            );
        } else if outcome == "parse_error" {
            assert!(
                actual.is_err(),
                "Go rejected packet but Rust accepted it: case={cases}, ipv6={ipv6}, packet={}",
                base64(&packet)
            );
        } else {
            let actual = actual?;
            match (expected, actual) {
                (Some(expected), Some(actual)) => assert_eq!(
                    base64(&actual),
                    expected,
                    "reply mismatch: case={cases}, ipv6={ipv6}, packet={}",
                    base64(&packet)
                ),
                (None, None) => {}
                (expected, actual) => panic!(
                    "outcome mismatch: case={cases}, ipv6={ipv6}, Go={outcome}, expected_payload={}, Rust_has_payload={}, packet={}",
                    expected.is_some(),
                    actual.is_some(),
                    base64(&packet)
                ),
            }
        }
        cases += 1;
    }

    println!(
        "DHCPv4/v6 parser differential fuzz: seed={seed}, {cases} packets, {:.3}s, zero differences",
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

fn fuzz_packet(rng: &mut u64, case: u64, ipv6: bool, mac: [u8; 6]) -> Vec<u8> {
    let mode = fuzz_next(rng);
    if mode.is_multiple_of(5) {
        let length = (fuzz_next(rng) % 512) as usize;
        return fuzz_bytes(rng, length);
    }

    let mut packet = if ipv6 {
        if mode.is_multiple_of(3) {
            v6_solicit_packet(mac)
        } else {
            v6_request_packet(
                mac,
                &[0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0x5e, 0, 0x53, 0xff],
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x100),
            )
        }
    } else {
        let mut packet = v4_discover_with_prl(mac, &[1, 3, 6, 15, 22, 23, 51, 54]);
        if let Some(message_type) = packet.get_mut(242) {
            *message_type = [1, 3, 4, 7][(mode as usize / 3) % 4];
        }
        packet
    };

    let mutations = (fuzz_next(rng) % 7) as usize;
    for _ in 0..mutations {
        if packet.is_empty() {
            break;
        }
        let index = (fuzz_next(rng) as usize) % packet.len();
        packet[index] ^= fuzz_next(rng) as u8;
    }
    if fuzz_next(rng).is_multiple_of(4) {
        let extra = (fuzz_next(rng) % 64) as usize;
        packet.extend(fuzz_bytes(rng, extra));
    }
    if ipv6 && packet.len() >= 4 && mode.is_multiple_of(4) {
        packet[0] = [1, 3, 4, 5, 6, 7, 8, 9, 11][(case as usize / 2) % 9];
    }

    packet
}

fn fuzz_next(rng: &mut u64) -> u64 {
    let mut value = *rng;
    value ^= value << 13;
    value ^= value >> 7;
    value ^= value << 17;
    *rng = value;
    value
}

fn fuzz_bytes(rng: &mut u64, length: usize) -> Vec<u8> {
    (0..length).map(|_| fuzz_next(rng) as u8).collect()
}

fn v4_discover_packet(mac: [u8; 6]) -> Vec<u8> {
    let mut packet = vec![0; 244];
    packet[0] = 1;
    packet[1] = 1;
    packet[2] = 6;
    packet[7] = 1;
    packet[28..34].copy_from_slice(&mac);
    packet[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    packet[240..244].copy_from_slice(&[53, 1, 1, 255]);
    packet
}

fn v4_discover_with_prl(mac: [u8; 6], codes: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 240];
    packet[0] = 1;
    packet[1] = 1;
    packet[2] = 6;
    packet[7] = 1;
    packet[28..34].copy_from_slice(&mac);
    packet[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    packet.extend_from_slice(&[53, 1, 1, 55, codes.len() as u8]);
    packet.extend_from_slice(codes);
    packet.push(255);

    packet
}

fn v6_solicit_packet(mac: [u8; 6]) -> Vec<u8> {
    let mut packet = vec![1, 1, 2, 3];
    let client_duid = [
        0, 1, 0, 0, 0, 0, 0, 1, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
    ];
    packet.extend_from_slice(&[0, 1, 0, client_duid.len() as u8]);
    packet.extend_from_slice(&client_duid);
    packet.extend_from_slice(&[0, 3, 0, 12, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    packet
}

fn v6_request_packet(mac: [u8; 6], server_id: &[u8], ip: Ipv6Addr) -> Vec<u8> {
    let mut packet = vec![3, 1, 2, 3];
    let client_duid = [
        0, 1, 0, 0, 0, 0, 0, 1, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
    ];
    packet.extend_from_slice(&[0, 1, 0, client_duid.len() as u8]);
    packet.extend_from_slice(&client_duid);
    packet.extend_from_slice(&[0, 2, 0, server_id.len() as u8]);
    packet.extend_from_slice(server_id);
    packet.extend_from_slice(&[0, 6, 0, 2, 0, 23]);
    let mut ia_na = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    ia_na.extend_from_slice(&[0, 5, 0, 24]);
    ia_na.extend_from_slice(&ip.octets());
    ia_na.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    packet.extend_from_slice(&[0, 3, 0, ia_na.len() as u8]);
    packet.extend_from_slice(&ia_na);

    packet
}

fn v6_confirm_packet(mac: [u8; 6], ip: Ipv6Addr) -> Vec<u8> {
    let mut packet = vec![4, 0, 0, 1];
    let client_duid = [0, 3, 0, 1, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]];
    packet.extend_from_slice(&[0, 1, 0, client_duid.len() as u8]);
    packet.extend_from_slice(&client_duid);

    let mut ia_na = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    ia_na.extend_from_slice(&[0, 5, 0, 24]);
    ia_na.extend_from_slice(&ip.octets());
    ia_na.extend_from_slice(&[0; 8]);
    packet.extend_from_slice(&[0, 3, 0, ia_na.len() as u8]);
    packet.extend_from_slice(&ia_na);

    packet
}

fn v4_selecting_request_packet(mac: [u8; 6], requested: Ipv4Addr) -> Vec<u8> {
    let mut packet = vec![0; 240];
    packet[0] = 1;
    packet[1] = 1;
    packet[2] = 6;
    packet[7] = 1;
    packet[28..34].copy_from_slice(&mac);
    packet[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    packet.extend_from_slice(&[53, 1, 3, 50, 4]);
    packet.extend_from_slice(&requested.octets());
    packet.extend_from_slice(&[54, 4, 192, 0, 2, 2, 255]);
    packet
}

fn insert_v4_option(
    mut packet: Vec<u8>,
    code: u8,
    value: &[u8],
) -> Result<Vec<u8>, std::io::Error> {
    let end = packet[240..]
        .iter()
        .position(|byte| *byte == 255)
        .map(|offset| offset + 240)
        .ok_or_else(|| std::io::Error::other("DHCP option list has no end marker"))?;
    let mut option = Vec::with_capacity(value.len() + 2);
    option.extend_from_slice(&[code, value.len() as u8]);
    option.extend_from_slice(value);
    packet.splice(end..end, option);
    Ok(packet)
}

fn v4_decline_packet(mac: [u8; 6], requested: Ipv4Addr) -> Vec<u8> {
    let mut packet = vec![0; 240];
    packet[0] = 1;
    packet[1] = 1;
    packet[2] = 6;
    packet[7] = 1;
    packet[28..34].copy_from_slice(&mac);
    packet[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    packet.extend_from_slice(&[53, 1, 4, 50, 4]);
    packet.extend_from_slice(&requested.octets());
    packet.extend_from_slice(&[54, 4, 192, 0, 2, 2, 255]);
    packet
}

fn v4_release_packet(mac: [u8; 6], ciaddr: Ipv4Addr) -> Vec<u8> {
    let mut packet = v4_discover_packet(mac);
    packet[12..16].copy_from_slice(&ciaddr.octets());
    packet[240..244].copy_from_slice(&[53, 1, 7, 255]);
    packet.truncate(244);
    packet
}

fn test_lease(ip: Ipv4Addr, hostname: &str, mac: Vec<u8>, expiry: Time, is_static: bool) -> Lease {
    Lease {
        zone: String::new(),
        ip: IpAddr::V4(ip),
        expiry,
        hostname: hostname.to_owned(),
        mac,
        is_static,
    }
}

fn legacy_v4_config(range_start: Ipv4Addr, range_end: Ipv4Addr) -> LegacyV4Config {
    LegacyV4Config {
        gateway_ip: Ipv4Addr::new(192, 0, 2, 1),
        subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        range_start,
        range_end,
        server_ip: Ipv4Addr::new(192, 0, 2, 2),
        lease_duration_seconds: 86_400,
        options: Vec::new(),
    }
}

fn ip(text: &str) -> Option<IpAddr> {
    text.parse().ok()
}

fn v4(gateway: &str, mask: &str, start: &str, end: &str) -> V4ServerConf {
    V4ServerConf {
        gateway_ip: ip(gateway),
        subnet_mask: ip(mask),
        range_start: ip(start),
        range_end: ip(end),
    }
}

#[test]
fn legacy_ipv4_configuration_validation_matches_go() -> Result<(), Box<dyn std::error::Error>> {
    let cases = [
        (None, json!({"op":"validate_legacy_v4"})),
        (
            Some(v4(
                "192.0.2.1",
                "255.255.255.0",
                "192.0.2.100",
                "192.0.2.200",
            )),
            json!({"op":"validate_legacy_v4","validation":{"gateway_ip":"192.0.2.1","subnet_mask":"255.255.255.0","range_start":"192.0.2.100","range_end":"192.0.2.200"}}),
        ),
        (
            Some(v4(
                "192.0.2.100",
                "255.255.255.0",
                "192.0.2.100",
                "192.0.2.200",
            )),
            json!({"op":"validate_legacy_v4","validation":{"gateway_ip":"192.0.2.100","subnet_mask":"255.255.255.0","range_start":"192.0.2.100","range_end":"192.0.2.200"}}),
        ),
        (
            Some(v4(
                "192.0.2.1",
                "255.255.255.0",
                "192.0.2.200",
                "192.0.2.100",
            )),
            json!({"op":"validate_legacy_v4","validation":{"gateway_ip":"192.0.2.1","subnet_mask":"255.255.255.0","range_start":"192.0.2.200","range_end":"192.0.2.100"}}),
        ),
        (
            Some(v4(
                "192.0.2.1",
                "255.255.255.0",
                "198.51.100.100",
                "198.51.100.200",
            )),
            json!({"op":"validate_legacy_v4","validation":{"gateway_ip":"192.0.2.1","subnet_mask":"255.255.255.0","range_start":"198.51.100.100","range_end":"198.51.100.200"}}),
        ),
        (
            Some(v4(
                "192.0.2.1",
                "255.255.255.0",
                "192.0.2.100",
                "198.51.100.200",
            )),
            json!({"op":"validate_legacy_v4","validation":{"gateway_ip":"192.0.2.1","subnet_mask":"255.255.255.0","range_start":"192.0.2.100","range_end":"198.51.100.200"}}),
        ),
        (
            Some(v4("", "255.255.255.0", "192.0.2.100", "192.0.2.200")),
            json!({"op":"validate_legacy_v4","validation":{"gateway_ip":"","subnet_mask":"255.255.255.0","range_start":"192.0.2.100","range_end":"192.0.2.200"}}),
        ),
        (
            Some(v4("192.0.2.1", "2001:db8::1", "192.0.2.100", "192.0.2.200")),
            json!({"op":"validate_legacy_v4","validation":{"gateway_ip":"192.0.2.1","subnet_mask":"2001:db8::1","range_start":"192.0.2.100","range_end":"192.0.2.200"}}),
        ),
        (
            Some(v4(
                "192.0.2.1",
                "255.0.255.0",
                "198.51.100.1",
                "198.51.100.2",
            )),
            json!({"op":"validate_legacy_v4","validation":{"gateway_ip":"192.0.2.1","subnet_mask":"255.0.255.0","range_start":"198.51.100.1","range_end":"198.51.100.2"}}),
        ),
        (
            Some(v4(
                "::ffff:192.0.2.1",
                "::ffff:255.255.255.0",
                "::ffff:192.0.2.100",
                "::ffff:192.0.2.200",
            )),
            json!({"op":"validate_legacy_v4","validation":{"gateway_ip":"::ffff:192.0.2.1","subnet_mask":"::ffff:255.255.255.0","range_start":"::ffff:192.0.2.100","range_end":"::ffff:192.0.2.200"}}),
        ),
    ];
    let mut go = Oracle::start()?;
    for (config, request) in cases {
        let response = go.call_envelope(request)?;
        let got = validate_legacy_v4(config.as_ref())
            .err()
            .map(|err| err.to_string());
        assert_eq!(got.as_deref(), response["err"].as_str());
    }

    Ok(())
}

#[allow(dead_code)]
fn _lease_type_is_constructible() {
    let _ = Lease {
        zone: String::new(),
        expiry: Time::default(),
        hostname: String::new(),
        ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        is_static: false,
        mac: Vec::new(),
    };
}
