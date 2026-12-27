use std::io::{BufRead as _, BufReader, BufWriter, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use agh_dhcp::{Lease, LeaseDb, LegacyV4Config, LegacyV4Server, V4ServerConf, validate_legacy_v4};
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
fn missing_database_is_empty_and_uncommitted_dynamic_leases_are_not_written()
-> Result<(), Box<dyn std::error::Error>> {
    let path = temp_file();
    let _ = std::fs::remove_file(&path);
    assert!(LeaseDb::load(&path)?.is_empty());

    let uncommitted = Lease {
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
        expiry: Time::default(),
        hostname: String::new(),
        ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        is_static: false,
        mac: Vec::new(),
    };
}
