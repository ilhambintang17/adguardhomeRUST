//! The whole service against `internal/dhcpd`: the same packets, API requests
//! and clock steps go to both, and the replies, responses, notifications, lease
//! lists and database files must be equal.
//!
//! Set `AGH_FUZZ_SECS` to run random sequences for that long, and
//! `AGH_FUZZ_SEED` to start from another seed.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use agh_dhcp::{
    ConflictProbe, Destination, Dhcp, DhcpSettings, Host, Iface, Notify, RaParams, Running,
    StaticIpError, V4Settings, V6Settings, Write, v4_writes,
};
use agh_json::Time;
use serde_json::{Value, json};

type Res<T = ()> = Result<T, Box<dyn std::error::Error>>;

const EPOCH: i64 = 946_684_800;
const SERVER_MAC: [u8; 6] = [0, 0, 0x5e, 0, 0x53, 0xff];
const SERVER_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const SERVER_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const SECOND_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const SECOND_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);

struct Dummy;
impl Running for Dummy {}

#[derive(Default)]
struct Mock {
    seconds: AtomicI64,
    /// Makes the interface disappear, as it is for the Go harness.
    gone: AtomicBool,
    two_addresses: AtomicBool,
}

impl Host for Mock {
    fn now(&self) -> Time {
        let seconds = EPOCH + self.seconds.load(Ordering::SeqCst);
        Time::from_unix_nanos(seconds * 1_000_000_000)
    }

    fn interfaces(&self) -> Result<Vec<Iface>, String> {
        if self.gone.load(Ordering::SeqCst) {
            return Ok(Vec::new());
        }

        let mut v4 = vec![SERVER_V4];
        let mut v6 = vec![SERVER_V6];
        if self.two_addresses.load(Ordering::SeqCst) {
            v4.push(SECOND_V4);
            v6.push(SECOND_V6);
        }

        Ok(vec![Iface {
            name: "oracle0".to_owned(),
            index: 1,
            mtu: 1500,
            mac: SERVER_MAC.to_vec(),
            flags: "up|broadcast|multicast".to_owned(),
            loopback: false,
            broadcast: true,
            v4,
            v4_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            v6,
        }])
    }

    fn listen_v4(
        &self,
        _: Arc<Dhcp>,
        _: &Iface,
        _: Ipv4Addr,
        _: Ipv4Addr,
    ) -> Result<Box<dyn Running>, String> {
        Ok(Box::new(Dummy))
    }

    fn listen_v6(&self, _: Arc<Dhcp>, _: &Iface) -> Result<Box<dyn Running>, String> {
        Ok(Box::new(Dummy))
    }

    fn advertise(&self, _: &Iface, _: RaParams) -> Result<Box<dyn Running>, String> {
        Ok(Box::new(Dummy))
    }

    fn probe(&self, _: u32) -> ConflictProbe {
        Box::new(|_| false)
    }

    fn check_other_dhcp(&self, _: &str) -> (Result<bool, String>, Result<bool, String>) {
        (Ok(false), Ok(false))
    }

    fn has_static_ip(&self, _: &str) -> Result<bool, StaticIpError> {
        Ok(true)
    }

    fn set_static_ip(&self, _: &str) -> Result<(), String> {
        Ok(())
    }

    fn subnet_text(&self, _: &str) -> String {
        "invalid Prefix".to_owned()
    }

    fn gateway_ip(&self, _: &str) -> Option<Ipv4Addr> {
        None
    }

    fn log_error(&self, _: &str) {}
}

/// The configuration both sides start with.
#[derive(Clone, Debug)]
struct Config {
    gateway: &'static str,
    mask: &'static str,
    start: &'static str,
    end: &'static str,
    start_v6: &'static str,
    lease_duration: u32,
    options: Vec<String>,
    /// The interface has two addresses of each family instead of one.
    two_addresses: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            gateway: "192.0.2.1",
            mask: "255.255.255.0",
            start: "192.0.2.100",
            end: "192.0.2.103",
            start_v6: "2001:db8::100",
            lease_duration: 3600,
            options: Vec::new(),
            two_addresses: false,
        }
    }
}

#[derive(Clone, Debug)]
enum Step {
    V4(Vec<u8>),
    V6(Vec<u8>),
    Advance(u32),
    Http(&'static str, &'static str, String),
    Restart,
    /// Puts a directory in place of the lease database.
    DbDir,
    /// Takes all permissions from the lease database.
    DbNoPerm,
    Leases,
    Lookup(&'static str, &'static str),
}

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap_or(Path::new("."))
}

fn temp_dir(prefix: &str) -> Res<PathBuf> {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}",
        std::process::id(),
        COUNT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir)?;

    Ok(dir)
}

/// The test binary of `internal/dhcpd` with the legacy harness in it.
fn harness() -> Res<&'static Path> {
    static BINARY: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    let built = BINARY.get_or_init(|| {
        let build = || -> Res<PathBuf> {
            let dir = temp_dir("agh-dhcp-harness")?;
            let overlay = dir.join("overlay.json");
            let target = root().join("internal/dhcpd/zz_oracle_internal_test.go");
            let source = root().join("rust/oracle/dhcp/legacy/harness.go.overlay");
            let map = json!({"Replace": {target.to_string_lossy(): source}});
            std::fs::write(&overlay, map.to_string())?;
            let binary = dir.join("dhcpd.test");
            let status = Command::new("go")
                .current_dir(root())
                .args(["test", "-c", "-overlay"])
                .arg(&overlay)
                .arg("-o")
                .arg(&binary)
                .arg("./internal/dhcpd")
                .status()?;
            if !status.success() {
                return Err("the Go harness did not build".into());
            }

            Ok(binary)
        };
        build().map_err(|e| e.to_string())
    });

    Ok(built.as_ref().map_err(Clone::clone)?)
}

/// Runs the sequences in one Go process.
fn go(requests: &[Value]) -> Res<Vec<Value>> {
    let mut child = Command::new(harness()?)
        .args(["-test.run", "^TestOracleLegacy$"])
        .env("AGH_DHCP_LEGACY_ORACLE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let input: String = requests.iter().map(|r| format!("{r}\n")).collect();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output()?;
    writer.join().map_err(|_| "writer panicked")??;
    let answers = String::from_utf8(output.stdout)?
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(serde_json::from_str)
        .collect::<Result<Vec<Value>, _>>()?;

    Ok(answers)
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                char::from(TABLE[(n >> (18 - 6 * i) & 63) as usize])
            } else {
                '='
            });
        }
    }

    out
}

fn request(config: &Config, file: Option<&[u8]>, steps: &[Step]) -> Value {
    let steps: Vec<Value> = steps
        .iter()
        .map(|step| match step {
            Step::V4(packet) => json!({"op": "v4", "packet": base64(packet)}),
            Step::V6(packet) => json!({"op": "v6", "packet": base64(packet)}),
            Step::Advance(seconds) => json!({"op": "advance", "seconds": seconds}),
            Step::Http(method, path, body) => {
                json!({"op": "http", "method": method, "path": path, "body": body})
            }
            Step::Restart => json!({"op": "restart"}),
            Step::DbDir => json!({"op": "db_dir"}),
            Step::DbNoPerm => json!({"op": "db_noperm"}),
            Step::Leases => json!({"op": "leases"}),
            Step::Lookup(ip, host) => json!({"op": "lookup", "ip": ip, "host": host}),
        })
        .collect();
    let or_null = |s: &str| if s.is_empty() { Value::Null } else { json!(s) };
    let dns = if config.two_addresses {
        ["192.0.2.2", "192.0.2.3", "2001:db8::1", "2001:db8::9"]
    } else {
        ["192.0.2.2", "192.0.2.2", "2001:db8::1", "2001:db8::1"]
    };
    let mut request = json!({
        "config": {
            "gateway_ip": or_null(config.gateway),
            "subnet_mask": or_null(config.mask),
            "range_start": or_null(config.start),
            "range_end": or_null(config.end),
            "range_start_v6": or_null(config.start_v6),
            "lease_duration": config.lease_duration,
            "options": config.options,
            "dns": dns,
        },
        "steps": steps,
    });
    if let Some(file) = file {
        request["file"] = json!(base64(file));
    }

    request
}

/// The Rust service in the state of the Go harness.
struct Service {
    dhcp: Arc<Dhcp>,
    host: Arc<Mock>,
    settings: DhcpSettings,
    notified: Arc<Mutex<Vec<u8>>>,
}

type Events = Arc<Mutex<Vec<u8>>>;

fn open(settings: &DhcpSettings, host: &Arc<Mock>) -> Res<(Arc<Dhcp>, Events)> {
    host.gone.store(false, Ordering::SeqCst);
    let dhcp = Dhcp::new(settings.clone(), host.clone())?;
    dhcp.start()?;
    // The harness configures the servers without starting them.
    host.gone.store(true, Ordering::SeqCst);
    let notified = Arc::new(Mutex::new(Vec::new()));
    let events = notified.clone();
    dhcp.on_change(move |event: Notify| {
        if let Ok(mut events) = events.lock() {
            events.push(event as u8);
        }
    });

    Ok((dhcp, notified))
}

fn settings(config: &Config, data_dir: PathBuf) -> Res<DhcpSettings> {
    let addr = |s: &str| {
        if s.is_empty() {
            Ok(agh_base::netip::Addr::default())
        } else {
            agh_base::netip::Addr::parse(s).map_err(|e| e.to_string())
        }
    };

    Ok(DhcpSettings {
        enabled: true,
        interface_name: "oracle0".to_owned(),
        local_domain_name: "lan".to_owned(),
        data_dir,
        v4: V4Settings {
            gateway_ip: addr(config.gateway)?,
            subnet_mask: addr(config.mask)?,
            range_start: addr(config.start)?,
            range_end: addr(config.end)?,
            lease_duration: config.lease_duration,
            icmp_timeout: 0,
            options: config.options.clone(),
        },
        v6: V6Settings {
            range_start: addr(config.start_v6)?,
            lease_duration: config.lease_duration,
            ra_slaac_only: false,
            ra_allow_slaac: false,
        },
    })
}

impl Service {
    fn step(&mut self, step: &Step) -> Res<Value> {
        if let Ok(mut events) = self.notified.lock() {
            events.clear();
        }
        let mut result = json!({});
        let mut writes = Vec::new();
        let now = self.host.now();
        match step {
            Step::V4(packet) => {
                // The listener replaces the unspecified source of a client.
                let peer = SocketAddrV4::new(Ipv4Addr::BROADCAST, 68);
                if let Some((destination, reply)) = self.dhcp.handle_v4(packet, peer) {
                    let broadcast = Ipv4Addr::new(192, 0, 2, 255);
                    let (planned, _) =
                        v4_writes(&destination, &SERVER_MAC, SERVER_V4, broadcast, &reply);
                    for write in planned {
                        writes.push(match write {
                            Write::Udp(address) => json!({
                                "conn": "udp",
                                "dest": address.to_string(),
                                "payload": base64(&reply),
                            }),
                            Write::Frame(mac, frame) => json!({
                                "conn": "raw",
                                "dest": agh_base::netutil::format_mac(&mac),
                                "payload": base64(&frame),
                            }),
                        });
                    }
                    let _: Destination = destination;
                }
            }
            Step::V6(packet) => {
                if let Some(reply) = self.dhcp.handle_v6(packet) {
                    writes.push(json!({
                        "conn": "udp",
                        "dest": "[fe80::1]:546",
                        "payload": base64(&reply),
                    }));
                }
            }
            Step::Advance(seconds) => {
                self.host
                    .seconds
                    .fetch_add(i64::from(*seconds), Ordering::SeqCst);
            }
            Step::Http(method, path, body) => {
                let response = self.dhcp.handle_http(method, path, body.as_bytes());
                result["http"] = match response {
                    Some(r) => json!({
                        "status": r.status,
                        "body": String::from_utf8_lossy(&r.body),
                    }),
                    None => json!({"status": 404, "body": "404 page not found\n"}),
                };
            }
            Step::Restart => {
                let (dhcp, notified) = open(&self.settings, &self.host)?;
                self.dhcp = dhcp;
                self.notified = notified;
            }
            Step::DbDir => {
                let path = self.settings.data_dir.join("leases.json");
                std::fs::remove_file(&path)?;
                std::fs::create_dir(path)?;
            }
            Step::DbNoPerm => {
                let path = self.settings.data_dir.join("leases.json");
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o0))?;
            }
            Step::Leases => {
                let mut leases = self.dhcp.leases();
                leases.sort_by_key(|l| l.ip);
                result["leases"] = leases
                    .iter()
                    .map(|l| {
                        json!({
                            "IP": l.address(),
                            "Expiry": rfc3339(l.expiry),
                            "Hostname": l.hostname,
                            "HWAddr": base64(&l.mac),
                            "IsStatic": l.is_static,
                        })
                    })
                    .collect();
            }
            Step::Lookup(ip, host) => {
                let ip: IpAddr = ip.parse()?;
                result["lookup"] = json!({
                    "host": self.dhcp.host_by_ip(ip),
                    "ip": self.dhcp.ip_by_host(host).map_or(String::new(), |a| a.to_string()),
                    "mac": self
                        .dhcp
                        .mac_by_ip(ip)
                        .map_or(String::new(), |m| agh_base::netutil::format_mac(&m)),
                });
            }
        }
        let _ = now;
        result["writes"] = Value::Array(writes);
        let events = self.notified.lock().map_or(Vec::new(), |e| e.clone());
        result["notify"] = json!(events);
        let file = std::fs::read_to_string(self.settings.data_dir.join("leases.json"));
        result["file"] = file.map_or(Value::Null, Value::String);

        Ok(result)
    }
}

/// `time.RFC3339Nano` in UTC, for whole seconds.
fn rfc3339(time: Time) -> String {
    if time == Time::default() {
        return "0001-01-01T00:00:00Z".to_owned();
    }
    let days = time.unix.div_euclid(86_400);
    let rest = time.unix.rem_euclid(86_400);
    // Days since 1970 to a civil date, after Howard Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);

    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// The parts of a Go step result that the Rust side reports, normalized.
fn expected(go: &Value, step: &Step) -> Value {
    let mut result = json!({
        "writes": go.get("writes").cloned().unwrap_or_else(|| json!([])),
        "notify": go.get("notify").cloned().unwrap_or_else(|| json!([])),
        "file": go.get("file").cloned().unwrap_or(Value::Null),
    });
    if let Some(http) = go.get("http") {
        result["http"] = http.clone();
    }
    if matches!(step, Step::Leases) {
        result["leases"] = go.get("leases").cloned().unwrap_or_else(|| json!([]));
    }
    if let Some(lookup) = go.get("lookup") {
        result["lookup"] = lookup.clone();
    }

    result
}

fn normalize(mut value: Value, step: &Step) -> Value {
    // Stopping a started server notifies; the harness never starts one.
    if matches!(step, Step::Http(..))
        && let Some(events) = value["notify"].as_array_mut()
    {
        events.retain(|e| e != 3);
    }
    // Leases with the same address have no order: Go sorts them unstably.
    if let Some(leases) = value["leases"].as_array_mut() {
        leases.sort_by_key(ToString::to_string);
    }

    value
}

#[derive(Default)]
struct Seen {
    panics: usize,
    replies: usize,
    statuses: BTreeSet<u64>,
}

/// Runs the Rust side against the Go answer. Returns the first difference.
fn compare(
    config: &Config,
    file: Option<&[u8]>,
    steps: &[Step],
    answer: &Value,
    seen: &mut Seen,
) -> Res {
    let data_dir = temp_dir("agh-dhcp-service")?;
    if let Some(file) = file {
        std::fs::write(data_dir.join("leases.json"), file)?;
    }
    let settings = settings(config, data_dir.clone())?;
    let host = Arc::new(Mock::default());
    host.two_addresses
        .store(config.two_addresses, Ordering::SeqCst);
    let rust = open(&settings, &host);
    let outcome = (|| -> Res {
        if let Some(err) = answer.get("err").and_then(Value::as_str) {
            return match rust {
                Err(rust) if rust.to_string() == err => Ok(()),
                Err(rust) => Err(format!("go fails with {err:?}, rust with {rust:?}").into()),
                Ok(_) => Err(format!("only go fails: {err}").into()),
            };
        }
        let (dhcp, notified) = rust?;
        let mut service = Service {
            dhcp,
            host: host.clone(),
            settings: settings.clone(),
            notified,
        };
        let results = answer["ok"].as_array().ok_or("no results")?;
        for (index, (step, go)) in steps.iter().zip(results).enumerate() {
            if go["outcome"] == "panic" {
                // Go's state is unknown after a panic.
                seen.panics += 1;
                return Ok(());
            }
            let want = normalize(expected(go, step), step);
            let got = normalize(service.step(step)?, step);
            seen.replies += got["writes"].as_array().map_or(0, Vec::len);
            if let Some(status) = got["http"]["status"].as_u64() {
                seen.statuses.insert(status);
            }
            if want != got {
                return Err(format!(
                    "step {index} of {config:?}: {step:?}\nfile {:?}\n go: {want}\nrust: {got}\ngo errors: {}",
                    file.map(String::from_utf8_lossy),
                    go["errors"],
                )
.into());
            }
        }

        Ok(())
    })();
    std::fs::remove_dir_all(data_dir)?;

    outcome
}

type Case = (Config, Option<Vec<u8>>, Vec<Step>);

fn check(cases: &[Case], seen: &mut Seen) -> Res {
    let requests: Vec<Value> = cases
        .iter()
        .map(|(config, file, steps)| request(config, file.as_deref(), steps))
        .collect();
    let answers = go(&requests)?;
    assert_eq!(answers.len(), cases.len(), "answers of the Go harness");
    for (case_index, ((config, file, steps), answer)) in cases.iter().zip(&answers).enumerate() {
        compare(config, file.as_deref(), steps, answer, seen)
            .map_err(|err| format!("case {case_index}: {err}"))?;
    }

    Ok(())
}

/* Packets */

const COOKIE: [u8; 4] = [99, 130, 83, 99];

struct V4 {
    kind: u8,
    mac: Vec<u8>,
    flags: u16,
    ciaddr: [u8; 4],
    giaddr: [u8; 4],
    options: Vec<(u8, Vec<u8>)>,
}

impl V4 {
    fn new(kind: u8, client: u8) -> Self {
        Self {
            kind,
            mac: vec![2, 0, 0, 0, 0, client],
            flags: 0x8000,
            ciaddr: [0; 4],
            giaddr: [0; 4],
            options: Vec::new(),
        }
    }

    fn with(mut self, code: u8, value: &[u8]) -> Self {
        self.options.push((code, value.to_vec()));
        self
    }

    fn requested(self, last: u8) -> Self {
        self.with(50, &[192, 0, 2, last])
    }

    fn server(self) -> Self {
        self.with(54, &SERVER_V4.octets())
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = vec![1, 1, self.mac.len() as u8, 0, 0, 0, 0, 1, 0, 0];
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.ciaddr);
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&self.giaddr);
        out.extend_from_slice(&self.mac);
        out.resize(236, 0);
        out.extend_from_slice(&COOKIE);
        out.extend_from_slice(&[53, 1, self.kind]);
        for (code, value) in &self.options {
            out.push(*code);
            out.push(value.len() as u8);
            out.extend_from_slice(value);
        }
        out.push(255);
        out.resize(out.len().max(300), 0);

        out
    }

    fn step(&self) -> Step {
        Step::V4(self.bytes())
    }
}

fn option6(code: u16, value: &[u8]) -> Vec<u8> {
    let mut out = code.to_be_bytes().to_vec();
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);

    out
}

fn duid(client: u8) -> Vec<u8> {
    vec![0, 3, 0, 1, 2, 0, 0, 0, 0, client]
}

/// The identifier the Go harness gives its server.
fn server_duid() -> Vec<u8> {
    let mut duid = vec![0, 1, 0, 1, 0, 0, 0, 0];
    duid.extend_from_slice(&SERVER_MAC);

    duid
}

fn ia_na(address: Option<u8>) -> Vec<u8> {
    let mut body = vec![0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0];
    if let Some(last) = address {
        let mut ia = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(last))
            .octets()
            .to_vec();
        ia.extend_from_slice(&[0; 8]);
        body.extend(option6(5, &ia));
    }

    option6(3, &body)
}

fn v6(kind: u8, client: u8, server: Option<Vec<u8>>, extra: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![kind, 0, 0, 1];
    out.extend(option6(1, &duid(client)));
    if let Some(server) = server {
        out.extend(option6(2, &server));
    }
    for option in extra {
        out.extend_from_slice(option);
    }

    out
}

fn post(route: &'static str, body: impl Into<String>) -> Step {
    Step::Http("POST", route, body.into())
}

fn get(route: &'static str) -> Step {
    Step::Http("GET", route, String::new())
}

const ADD: &str = "/control/dhcp/add_static_lease";
const REMOVE: &str = "/control/dhcp/remove_static_lease";
const UPDATE: &str = "/control/dhcp/update_static_lease";
const STATUS: &str = "/control/dhcp/status";

fn lease(mac: &str, ip: &str, hostname: &str) -> String {
    json!({"mac": mac, "ip": ip, "hostname": hostname}).to_string()
}

/* Random sequences */

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);

        ((z ^ (z >> 31)) % n as u64) as usize
    }

    fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())].clone()
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    /// Changes, removes or adds bytes, to reach the parsers' error paths.
    fn mutate(&mut self, packet: &mut Vec<u8>, from: usize) {
        for _ in 0..=self.below(3) {
            if packet.len() <= from {
                return;
            }
            let at = from + self.below(packet.len() - from);
            match self.below(5) {
                0 => packet[at] = self.below(256) as u8,
                1 => packet[at] ^= 1 << self.below(8),
                2 => packet.truncate(at),
                3 => packet.insert(at, self.below(256) as u8),
                _ => {
                    packet.remove(at);
                }
            }
        }
    }
}

const HOSTNAMES: [&str; 10] = [
    "host",
    "Host Two",
    "host",
    "192-0-2-101",
    "  ",
    "a_b.c",
    "-x-",
    "ünï.example",
    "UPPER",
    "",
];
const V4_ADDRESSES: [&str; 8] = [
    "192.0.2.100",
    "192.0.2.101",
    "192.0.2.103",
    "192.0.2.50",
    "192.0.2.1",
    "192.0.2.2",
    "198.51.100.7",
    "::ffff:192.0.2.102",
];
const MACS: [&str; 7] = [
    "02:00:00:00:00:01",
    "02:00:00:00:00:02",
    "02-00-00-00-00-03",
    "0200.0000.0004",
    "02:00:00:00:00:00:00:05",
    "00:00:00:00:00:00",
    "bad",
];
const V6_ADDRESSES: [&str; 5] = [
    "2001:db8::100",
    "2001:db8::101",
    "2001:db8::5",
    "2001:db8:1::100",
    "fe80::1%eth0",
];

fn random_v4(r: &mut Random) -> Step {
    let mut packet = V4::new(
        r.pick(&[1, 1, 3, 3, 3, 4, 7, 8]),
        r.pick(&[1, 2, 3, 4, 5, 6]),
    );
    if r.chance(30) {
        packet.flags = 0;
    }
    let near = |r: &mut Random| r.pick(&[1, 2, 50, 100, 101, 102, 103, 104, 200]);
    if r.chance(25) {
        packet.ciaddr = [192, 0, 2, near(r)];
    }
    if r.chance(10) {
        packet.giaddr = [192, 0, 2, 50];
    }
    if r.chance(60) {
        let last = near(r);
        packet = packet.requested(last);
    }
    if r.chance(50) {
        packet = if r.chance(85) {
            packet.server()
        } else {
            packet.with(54, &[192, 0, 2, 9])
        };
    }
    if r.chance(40) {
        packet = packet.with(12, r.pick(&HOSTNAMES).as_bytes());
    }
    if r.chance(30) {
        packet = packet.with(
            55,
            &[r.below(256) as u8, 1, 3, 6, 15, 28, 51, r.below(256) as u8],
        );
    }
    if r.chance(10) {
        packet = packet.with(61, &[1, 2, 0, 0, 0, 0, 9]);
    }
    if r.chance(10) {
        packet = packet.with(82, &[1, 2, b'a', b'b']);
    }
    if r.chance(5) {
        packet = packet.with(r.below(255) as u8, &[r.below(256) as u8; 4]);
    }
    if r.chance(4) {
        packet.mac = vec![2; r.pick(&[0, 5, 8, 16])];
    }
    let mut bytes = packet.bytes();
    if r.chance(6) {
        // Past the fixed header, so that options get most of the changes.
        let from = if r.chance(20) { 0 } else { 236 };
        r.mutate(&mut bytes, from);
    }

    Step::V4(bytes)
}

fn random_v6(r: &mut Random) -> Step {
    let kind = r.pick(&[1, 1, 3, 3, 4, 5, 6, 8, 9, 11, 7]);
    let client = r.pick(&[1, 2, 3]);
    let server = match r.below(10) {
        0..=5 => Some(server_duid()),
        6 => Some(duid(9)),
        _ => None,
    };
    let mut extra = Vec::new();
    if r.chance(85) {
        let address = r.chance(60).then(|| r.pick(&[0, 1, 5]));
        extra.push(ia_na(address.map(|a: u8| a)));
    }
    if r.chance(40) {
        extra.push(option6(6, &r.pick(&[[0, 23], [0, 24]])));
    }
    if r.chance(15) {
        extra.push(option6(14, &[]));
    }
    if r.chance(10) {
        let code = r.below(150) as u16;
        let value: Vec<u8> = (0..r.below(20)).map(|_| r.below(4) as u8).collect();
        extra.push(option6(code, &value));
    }
    let mut bytes = v6(kind, client, server, &extra);
    if r.chance(10) {
        // A relayed message with the client's link-layer address.
        let mut relay = vec![12, 0];
        relay.extend_from_slice(&SERVER_V6.octets());
        let link_local: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0xff, 0xfe00, 1);
        relay.extend_from_slice(&link_local.octets());
        if r.chance(50) {
            relay.extend(option6(79, &[0, 1, 2, 0, 0, 0, 0, client]));
        }
        relay.extend(option6(9, &bytes));
        bytes = relay;
    }
    if r.chance(8) {
        r.mutate(&mut bytes, 0);
    }

    Step::V6(bytes)
}

fn random_body(r: &mut Random) -> String {
    let ip = if r.chance(70) {
        r.pick(&V4_ADDRESSES)
    } else {
        r.pick(&V6_ADDRESSES)
    };
    let mac = if r.chance(80) {
        r.pick(&MACS[..2])
    } else {
        r.pick(&MACS)
    };
    let mut body = lease(mac, ip, r.pick(&HOSTNAMES));
    if r.chance(5) {
        let mut bytes = body.into_bytes();
        r.mutate(&mut bytes, 0);
        body = String::from_utf8_lossy(&bytes).into_owned();
    }

    body
}

fn random_step(r: &mut Random) -> Step {
    match r.below(100) {
        0..=39 => random_v4(r),
        40..=59 => random_v6(r),
        60..=64 => Step::Advance(r.pick(&[1, 30, 1800, 3599, 3600, 3601, 90_000])),
        65..=79 => {
            let route = r.pick(&[ADD, ADD, ADD, REMOVE, UPDATE]);
            post(route, random_body(r))
        }
        80..=83 => get(STATUS),
        84..=85 => post("/control/dhcp/reset_leases", ""),
        86..=87 => Step::Restart,
        88..=91 => Step::Leases,
        _ => Step::Lookup(
            r.pick(&["192.0.2.100", "192.0.2.101", "2001:db8::100", "192.0.2.50"]),
            r.pick(&["host", "host-two", "192-0-2-101", "upper", ""]),
        ),
    }
}

fn random_case(seed: u64) -> Case {
    let r = &mut Random(seed);
    let mut config = Config::default();
    if r.chance(10) {
        config.options = vec![
            r.pick(&[
                "6 ips 192.0.2.53,192.0.2.54",
                "51 dur 2h",
                "15 text example",
                "3 del",
                "1 ip 255.255.0.0",
                "43 hex 0102ff",
                "19 bool true",
                "26 u16 1400",
                "28 ip 192.0.2.127",
                "7 u8 3",
                "nonsense",
            ])
            .to_owned(),
        ];
    }
    if r.chance(10) {
        config.lease_duration = 0;
    }
    let steps = (0..r.below(60) + 5).map(|_| random_step(r)).collect();

    (config, None, steps)
}

#[test]
fn static_lease_requests_match_go() -> Res {
    let mac = MACS[0];
    let mut steps = vec![get(STATUS)];
    for body in [
        "".to_owned(),
        "{".to_owned(),
        "[]".to_owned(),
        "null".to_owned(),
        "{}".to_owned(),
        r#"{"ip":1}"#.to_owned(),
        r#"{"ip":"x"}"#.to_owned(),
        lease("bad", "192.0.2.50", "a"),
        lease("02:00:00:00:00", "192.0.2.50", "a"),
        lease(mac, "", "a"),
        lease(mac, "198.51.100.1", "a"),
        lease(mac, "192.0.2.2", "a"),
        lease(mac, "192.0.2.1", "a"),
        lease(mac, "192.0.2.255", "a"),
        lease(mac, "192.0.2.50", "Bad Name!"),
        lease(mac, "192.0.2.50", "other"),
        lease(MACS[1], "192.0.2.50", "other2"),
        lease(MACS[1], "192.0.2.51", "bad-name"),
        lease(MACS[1], "192.0.2.51", ""),
        lease(MACS[2], "::ffff:192.0.2.52", ""),
        lease(MACS[3], "2001:db8::5", "v6 host"),
        lease(MACS[3], "2001:db8::5", "v6 host"),
        lease(MACS[4], "2001:db8::6", ""),
    ] {
        steps.push(post(ADD, body.clone()));
        steps.push(get(STATUS));
    }
    for body in [
        lease(mac, "192.0.2.50", "renamed"),
        lease(mac, "192.0.2.51", ""),
        lease(mac, "192.0.2.60", "moved"),
        lease(MACS[5], "192.0.2.99", "nobody"),
        lease(MACS[3], "2001:db8::7", "v6"),
        lease(MACS[5], "2001:db8::7", "v6"),
    ] {
        steps.push(post(UPDATE, body));
        steps.push(get(STATUS));
    }
    for body in [
        lease(mac, "192.0.2.60", "wrong"),
        lease(MACS[1], "192.0.2.60", "moved"),
        lease(mac, "192.0.2.60", "moved"),
        lease(mac, "192.0.2.60", "moved"),
        lease(MACS[3], "2001:db8::7", "v6"),
        lease(MACS[3], "2001:db8::7", ""),
    ] {
        steps.push(post(REMOVE, body));
        steps.push(get(STATUS));
    }
    steps.extend([
        Step::Leases,
        Step::Restart,
        Step::Leases,
        Step::Lookup("192.0.2.51", "bad-name"),
        post("/control/dhcp/reset_leases", ""),
        get(STATUS),
    ]);

    check(&[(Config::default(), None, steps)], &mut Seen::default())
}

#[test]
fn relay_peer_eui64_overrides_duid_mac_like_go() -> Res {
    let peer = Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0x00ff, 0xfe00, 1);
    let mut relay = vec![12, 0];
    relay.extend_from_slice(&SERVER_V6.octets());
    relay.extend_from_slice(&peer.octets());
    let inner = v6(1, 2, None, &[ia_na(None)]);
    relay.extend(option6(9, &inner));
    let steps = vec![Step::V6(relay), Step::Leases];

    check(&[(Config::default(), None, steps)], &mut Seen::default())
}

/// The legacy Go `TestV6GetLease` adds a static lease before the handshake.
/// It must be advertised on SOLICIT, accepted on REQUEST, and remain static.
#[test]
fn v6_static_lease_solicit_and_request_match_go() -> Res {
    let config = Config {
        start_v6: "2001:db8::5",
        ..Config::default()
    };
    let solicit_options = [ia_na(Some(5)), option6(6, &[0, 23])];
    let request_options = [ia_na(Some(5)), option6(6, &[0, 23])];
    let steps = vec![
        post(ADD, lease(MACS[0], "2001:db8::5", "static-six")),
        Step::V6(v6(1, 1, None, &solicit_options)),
        Step::V6(v6(3, 1, Some(server_duid()), &request_options)),
        Step::Leases,
        // The application only resolves host/IP lookups through DHCPv4, but
        // its MAC lookup also consults DHCPv6 leases.
        Step::Lookup("2001:db8::5", "static-six"),
    ];

    check(&[(config, None, steps)], &mut Seen::default())
}

#[test]
fn v6_dynamic_mac_lookup_expiry_and_absence_match_go() -> Res {
    let config = Config {
        start_v6: "2001:db8::5",
        lease_duration: 1,
        ..Config::default()
    };
    let options = [ia_na(Some(5))];
    let steps = vec![
        Step::V6(v6(1, 1, None, &options)),
        Step::V6(v6(3, 1, Some(server_duid()), &options)),
        Step::Lookup("2001:db8::5", "dynamic-six"),
        Step::Advance(2),
        Step::Lookup("2001:db8::5", "dynamic-six"),
        Step::Lookup("2001:db8::6", "missing-six"),
    ];

    check(&[(config, None, steps)], &mut Seen::default())
}

#[test]
fn duplicate_v6_option_request_lists_are_merged_like_go() -> Res {
    // Exact 82-byte DHCPv6 message from seed 2026160953, step 18. Go merges
    // repeated ORO options; the second list requests DNS option 23.
    let packet = vec![
        1, 0, 0, 1, 0, 1, 0, 10, 0, 3, 0, 1, 2, 0, 0, 0, 0, 1, 0, 6, 0, 10, 0, 3, 0, 1, 90, 0, 0,
        0, 0, 9, 0, 3, 0, 40, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 24, 32, 1, 13, 184, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 2, 0, 23,
    ];
    check(
        &[(Config::default(), None, vec![Step::V6(packet)])],
        &mut Seen::default(),
    )
}

#[test]
fn client_exchanges_match_go() -> Res {
    let mut steps = Vec::new();
    for client in 1..=5 {
        steps.push(V4::new(1, client).with(12, b"Client Name").step());
        let last = 99 + client;
        steps.push(V4::new(3, client).requested(last).server().step());
    }
    steps.extend([
        get(STATUS),
        V4::new(7, 1).requested(100).server().step(),
        V4::new(4, 2).requested(101).server().step(),
        V4::new(1, 6).step(),
        Step::Leases,
        Step::Advance(3601),
        V4::new(1, 7).step(),
        V4::new(3, 7).requested(101).step(),
        Step::Restart,
        get(STATUS),
    ]);
    let mut unicast = V4::new(1, 8);
    unicast.flags = 0;
    steps.push(unicast.step());
    for (kind, server, address) in [
        (1, None, None),
        (3, Some(server_duid()), Some(0)),
        (5, Some(server_duid()), Some(0)),
        (6, None, Some(0)),
        (4, None, Some(0)),
        (9, Some(server_duid()), Some(0)),
        (8, Some(server_duid()), Some(0)),
        (11, None, None),
    ] {
        for client in 1..=2 {
            let extra = [ia_na(address), option6(6, &[0, 23])];
            steps.push(Step::V6(v6(kind, client, server.clone(), &extra)));
        }
        steps.push(Step::Leases);
    }
    let mut seen = Seen::default();
    check(&[(Config::default(), None, steps)], &mut seen)?;
    assert_eq!(seen.panics, 0);
    assert!(seen.replies > 30, "{} replies", seen.replies);

    Ok(())
}

/// Every option type with good and bad values, and every bad shape.
#[test]
fn option_strings_match_go() -> Res {
    let values: [(&str, &[&str]); 10] = [
        (
            "bool",
            &["true", "T", "1", "0", "FALSE", "False", "yes", "tRue", ""],
        ),
        ("del", &["", "anything at all"]),
        (
            "dur",
            &[
                "1s",
                "2h5s",
                "1.5h",
                "0",
                "-1s",
                "100000000h",
                "1",
                "1d",
                "90m0s",
                " 1s",
                "",
                "1ns",
                "4294967297s",
            ],
        ),
        (
            "hex",
            &[
                "",
                "00",
                "0102FF",
                "0x01",
                "abc",
                "zz",
                "01 02",
                &"ab".repeat(300),
            ],
        ),
        (
            "ip",
            &[
                "192.0.2.9",
                "0.0.0.0",
                "::1",
                "::ffff:192.0.2.9",
                "192.0.2",
                "01.2.3.4",
                "x",
                "",
                " 192.0.2.9",
            ],
        ),
        (
            "ips",
            &[
                "192.0.2.9",
                "192.0.2.9,192.0.2.10",
                "192.0.2.9,",
                ",192.0.2.9",
                "192.0.2.9, 192.0.2.10",
                "192.0.2.9,::1",
                "",
                "a,b",
            ],
        ),
        (
            "text",
            &[
                "",
                "a",
                "two words  here",
                "ünï",
                "quo\"ted\\",
                &"x".repeat(600),
            ],
        ),
        (
            "u8",
            &["0", "255", "256", "-1", "+1", "0x1", "01", "", " 1", "1_0"],
        ),
        (
            "u16",
            &["0", "1500", "65535", "65536", "-1", "+1", "0x1", ""],
        ),
        ("u32", &["1"]),
    ];
    let mut options = vec![
        String::new(),
        " ".to_owned(),
        "1".to_owned(),
        "1 ip".to_owned(),
        "1 del".to_owned(),
        " 6 del ".to_owned(),
        "6  del".to_owned(),
        "6\tdel".to_owned(),
        "-1 del".to_owned(),
        "+1 del".to_owned(),
        "256 del".to_owned(),
        "x del".to_owned(),
        "0 hex 01".to_owned(),
        "255 hex 01".to_owned(),
        "1 DEL".to_owned(),
    ];
    let codes = [
        1, 3, 6, 12, 15, 26, 28, 43, 51, 53, 54, 58, 61, 81, 82, 121, 252,
    ];
    let mut next = codes.iter().cycle();
    for (kind, values) in values {
        for value in values {
            let code = next.next().copied().unwrap_or(1);
            options.push(format!("{code} {kind} {value}"));
        }
    }
    let requested: Vec<u8> = codes.iter().copied().chain([0, 255]).collect();
    let steps = vec![
        V4::new(1, 1).with(55, &requested).step(),
        V4::new(3, 1)
            .requested(100)
            .server()
            .with(55, &requested)
            .step(),
        V4::new(1, 2).step(),
    ];
    let mut cases: Vec<Case> = options
        .iter()
        .map(|option| {
            let config = Config {
                options: vec![option.clone()],
                ..Config::default()
            };

            (config, None, steps.clone())
        })
        .collect();
    // Later options replace or delete earlier ones.
    for chunk in options.chunks(7) {
        let config = Config {
            options: chunk.to_vec(),
            ..Config::default()
        };
        cases.push((config, None, steps.clone()));
    }
    let mut seen = Seen::default();
    check(&cases, &mut seen)?;
    assert_eq!(seen.panics, 0);

    Ok(())
}

/// Names from clients and from the API, around every rule of the normalizing
/// and the validation.
#[test]
fn hostnames_match_go() -> Res {
    const ALPHABET: [&str; 14] = [
        "a",
        "B",
        "1",
        "-",
        "_",
        ".",
        " ",
        "é",
        "İ",
        "!",
        "\u{0}",
        "xn--",
        "\u{212a}",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ];
    let r = &mut Random(7);
    let mut cases: Vec<Case> = Vec::new();
    for _ in 0..100 {
        let mut steps = Vec::new();
        for client in 1..=4 {
            let name: String = (0..r.below(8)).map(|_| r.pick(&ALPHABET)).collect();
            steps.push(V4::new(1, client).with(12, name.as_bytes()).step());
            let request = V4::new(3, client).requested(99 + client).server();
            steps.push(request.with(12, name.as_bytes()).step());
            let ip = format!("192.0.2.{}", 40 + client);
            let mac = format!("02:00:00:00:01:{client:02x}");
            steps.push(post(ADD, lease(&mac, &ip, &name)));
        }
        steps.push(get(STATUS));
        cases.push((Config::default(), None, steps));
    }
    check(&cases, &mut Seen::default())
}

/// The same text with every path replaced: the two sides use their own
/// temporary directories and file names.
fn without_paths(text: &str) -> String {
    text.trim_end()
        .split(' ')
        .map(|word| match word.strip_prefix('/') {
            Some(_) if word.ends_with(':') => "<path>:",
            Some(_) => "<path>",
            None => word,
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn database_io_errors_match_go() -> Res {
    let lease = |n: u8| {
        let ip = format!("192.0.2.{n}");
        let mac = format!("02:00:00:00:00:{n:02x}");
        post(
            "/control/dhcp/add_static_lease",
            json!({"mac": mac, "ip": ip, "hostname": format!("host{n}")}).to_string(),
        )
    };
    let reset = || post("/control/dhcp/reset_leases", "");
    let cases = [
        // The database cannot be replaced, then cannot be read.
        vec![lease(50), Step::DbDir, lease(51), reset(), Step::Restart],
        // The database cannot be opened.  Root can, on both sides.
        vec![lease(50), Step::DbNoPerm, Step::Restart],
    ];
    let config = Config::default();
    let requests: Vec<Value> = cases
        .iter()
        .map(|steps| request(&config, None, steps))
        .collect();
    let answers = go(&requests)?;
    assert_eq!(answers.len(), cases.len(), "answers of the Go harness");

    let mut failures = 0;
    for (steps, answer) in cases.iter().zip(&answers) {
        let data_dir = temp_dir("agh-dhcp-io")?;
        let settings = settings(&config, data_dir.clone())?;
        let host = Arc::new(Mock::default());
        let (dhcp, notified) = open(&settings, &host)?;
        let mut service = Service {
            dhcp,
            host,
            settings,
            notified,
        };
        let results = answer["ok"].as_array().ok_or("no results")?;
        for (step, go) in steps.iter().zip(results) {
            let mut want = normalize(expected(go, step), step);
            match service.step(step) {
                Ok(got) => {
                    let mut got = normalize(got, step);
                    for side in [&mut want, &mut got] {
                        if let Some(body) = side["http"]["body"].as_str() {
                            side["http"]["body"] = json!(without_paths(body));
                        }
                    }
                    assert_eq!(want, got, "{step:?}: {}", go["errors"]);
                }
                Err(err) => {
                    let errors = go["errors"].as_array().ok_or("go did not fail")?;
                    let go = errors.last().and_then(Value::as_str).ok_or("no error")?;
                    assert_eq!(without_paths(go), without_paths(&err.to_string()));
                    failures += 1;
                }
            }
        }
        std::fs::remove_dir_all(data_dir)?;
    }
    // A directory stops even root from loading.
    assert!(failures >= 1, "no restart failed");

    Ok(())
}

/// Rows of the Go test tables of `internal/dhcpd` that the other tests leave
/// out: refused declines and releases, lookups of static and expired leases, and
/// an interface with more than one address.
#[test]
fn declines_lookups_and_two_addresses_match_go() -> Res {
    let message = |kind, client, options: &[(u8, [u8; 4])], ciaddr| {
        let mut packet = V4::new(kind, client);
        packet.ciaddr = ciaddr;
        packet.options = options.iter().map(|(c, v)| (*c, v.to_vec())).collect();
        packet.step()
    };
    let server = (54, SERVER_V4.octets());
    let requested = |last| (50, [192, 0, 2, last]);
    let discover = |client| message(1, client, &[], [0; 4]);
    let request = |client, last| message(3, client, &[server, requested(last)], [0; 4]);
    let lookups = || {
        [
            Step::Lookup("192.0.2.50", "fixed"),
            Step::Lookup("192.0.2.100", "none"),
            Step::Leases,
        ]
    };

    let mut steps = vec![post(ADD, lease(MACS[0], "192.0.2.50", "fixed"))];
    steps.extend([discover(1), request(1, 100)]);
    for kind in [4, 7] {
        steps.extend([
            // Another client, another address, another subnet, no address.
            message(kind, 2, &[server, requested(100)], [0; 4]),
            message(kind, 1, &[server, requested(101)], [0; 4]),
            message(kind, 1, &[server, (50, [198, 51, 100, 7])], [0; 4]),
            message(kind, 1, &[server], [0; 4]),
            Step::Leases,
        ]);
    }
    steps.extend(lookups());
    steps.push(Step::Advance(3601));
    steps.extend(lookups());
    // Only `ciaddr` names the address.
    steps.extend([
        discover(1),
        request(1, 100),
        message(4, 1, &[server], [192, 0, 2, 100]),
        Step::Leases,
    ]);

    let two = Config {
        two_addresses: true,
        ..Config::default()
    };
    let dns_steps = vec![
        message(1, 1, &[], [0; 4]),
        {
            let mut packet = V4::new(1, 2);
            packet.options = vec![(55, vec![6])];
            packet.step()
        },
        request(1, 100),
        Step::V6(v6(1, 3, None, &[ia_na(None), option6(6, &[0, 23])])),
    ];

    let mut seen = Seen::default();
    check(
        &[(Config::default(), None, steps), (two, None, dns_steps)],
        &mut seen,
    )?;
    assert!(seen.panics == 0 && seen.replies > 0);

    Ok(())
}

const SET: &str = "/control/dhcp/set_config";

#[test]
fn configuration_requests_match_go() -> Res {
    let v4 = |gateway: &str, mask: &str, start: &str, end: &str| {
        json!({
            "gateway_ip": gateway, "subnet_mask": mask,
            "range_start": start, "range_end": end, "lease_duration": 60,
        })
    };
    let good = v4("192.0.2.1", "255.255.255.0", "192.0.2.10", "192.0.2.20");
    let mut bodies = vec![
        String::new(),
        "{".to_owned(),
        "[]".to_owned(),
        "null".to_owned(),
        r#"{"enabled":1}"#.to_owned(),
        r#"{"v4":1}"#.to_owned(),
        r#"{"v4":{"gateway_ip":"x"}}"#.to_owned(),
        r#"{"v4":{"lease_duration":-1}}"#.to_owned(),
        "{}".to_owned(),
        r#"{"enabled":false}"#.to_owned(),
        r#"{"enabled":true}"#.to_owned(),
        r#"{"enabled":null,"interface_name":"oracle1"}"#.to_owned(),
    ];
    for v4 in [
        json!({}),
        v4("", "255.255.255.0", "192.0.2.10", "192.0.2.20"),
        v4("192.0.2.1", "", "192.0.2.10", "192.0.2.20"),
        v4("192.0.2.1", "255.0.255.0", "192.0.2.10", "192.0.2.20"),
        v4("192.0.2.1", "255.255.255.0", "192.0.2.20", "192.0.2.10"),
        v4("192.0.2.1", "255.255.255.0", "192.0.2.10", "192.0.2.10"),
        v4("192.0.2.15", "255.255.255.0", "192.0.2.10", "192.0.2.20"),
        v4(
            "192.0.2.1",
            "255.255.255.0",
            "198.51.100.10",
            "198.51.100.20",
        ),
        v4("192.0.2.1", "255.255.0.0", "192.0.2.10", "192.0.3.20"),
        v4("192.0.2.1", "255.255.255.0", "", "192.0.2.20"),
        v4("192.0.2.1", "255.255.255.0", "192.0.2.10", ""),
        v4("2001:db8::1", "255.255.255.0", "192.0.2.10", "192.0.2.20"),
        v4(
            "::ffff:192.0.2.1",
            "255.255.255.0",
            "192.0.2.10",
            "192.0.2.20",
        ),
        v4(
            "192.0.2.1",
            "255.255.255.0",
            "::ffff:192.0.2.10",
            "192.0.2.20",
        ),
        good.clone(),
    ] {
        bodies.push(json!({"enabled": false, "v4": v4}).to_string());
    }
    for start in ["", "192.0.2.1", "::ffff:192.0.2.1", "2001:db8::200"] {
        let v6 = json!({"range_start": start, "lease_duration": 0});
        bodies.push(json!({"enabled": false, "v6": v6}).to_string());
        bodies.push(json!({"enabled": true, "v6": v6}).to_string());
    }
    let mut steps = vec![post(ADD, lease(MACS[0], "192.0.2.50", "kept"))];
    for body in bodies {
        steps.push(post(SET, body));
        steps.push(get(STATUS));
    }
    steps.extend([
        post("/control/dhcp/find_active_dhcp", ""),
        post("/control/dhcp/find_active_dhcp", "[]"),
        post("/control/dhcp/find_active_dhcp", "{}"),
        post("/control/dhcp/find_active_dhcp", r#"{"interface":""}"#),
        post("/control/dhcp/reset", ""),
        get(STATUS),
        Step::Leases,
        post(SET, json!({"enabled": false, "v4": good}).to_string()),
        get(STATUS),
    ]);
    let mut cases = vec![(Config::default(), None, steps)];

    // What `Create` accepts and rejects at startup.
    let base = Config::default();
    for config in [
        Config {
            gateway: "",
            ..base.clone()
        },
        Config {
            mask: "",
            ..base.clone()
        },
        Config {
            start: "",
            ..base.clone()
        },
        Config {
            end: "",
            ..base.clone()
        },
        Config {
            start: "",
            start_v6: "",
            ..base.clone()
        },
        Config {
            gateway: "192.0.2.101",
            ..base.clone()
        },
        Config {
            start: "192.0.2.103",
            end: "192.0.2.100",
            ..base.clone()
        },
        Config {
            start_v6: "",
            ..base.clone()
        },
        Config {
            start_v6: "192.0.2.9",
            ..base.clone()
        },
        Config {
            start: "",
            start_v6: "::ffff:192.0.2.9",
            ..base.clone()
        },
        Config {
            options: ["6 ips x", "300 hex 01", "1 dur 1h", ""]
                .map(str::to_owned)
                .into(),
            ..base
        },
    ] {
        let steps = vec![get(STATUS), V4::new(1, 1).step(), get(STATUS)];
        cases.push((config, None, steps));
    }
    // Lease files that do not load, or partly. A `null` row is left out: Go
    // crashes on it, while the service here fails to load.
    for file in [
        "",
        "{}",
        "[]",
        "null",
        r#"{"version":1}"#,
        r#"{"version":9,"leases":[]}"#,
        r#"{"version":1,"leases":[{"ip":"x"}]}"#,
        r#"{"version":1,"leases":[{"ip":"192.0.2.100","mac":"bad","static":true}]}"#,
        r#"{"version":1,"leases":[{"ip":"192.0.2.100","mac":"02:00:00:00:00:01","expires":"x"}]}"#,
        r#"{"version":1,"leases":[
            {"ip":"192.0.2.100","mac":"02:00:00:00:00:01","hostname":"Bad Name","static":true},
            {"ip":"192.0.2.100","mac":"02:00:00:00:00:02","static":true},
            {"ip":"192.0.2.101","mac":"02:00:00:00:00:02","expires":"2000-01-01T01:00:00+07:00"},
            {"ip":"192.0.2.101","mac":"02:00:00:00:00:03","expires":"2001-01-01T00:00:00.5Z"},
            {"ip":"198.51.100.1","mac":"02:00:00:00:00:04","static":true},
            {"ip":"192.0.2.200","mac":"02:00:00:00:00:05","expires":"2001-01-01T00:00:00Z"},
            {"ip":"2001:db8::101","mac":"02:00:00:00:00:06","expires":"2001-01-01T00:00:00Z"},
            {"ip":"2001:db8:1::1","mac":"02:00:00:00:00:07","expires":"2001-01-01T00:00:00Z"},
            {"ip":"fe80::1%eth0","mac":"02:00:00:00:00:08","static":true},
            {"ip":"2001:db8::101","mac":"02:00:00:00:00:09","static":true}
        ]}"#,
    ] {
        let steps = vec![
            get(STATUS),
            Step::Leases,
            V4::new(1, 1).step(),
            V4::new(3, 2).requested(101).step(),
            Step::Lookup("192.0.2.101", "bad-name"),
            post(ADD, lease(MACS[0], "192.0.2.102", "")),
            get(STATUS),
            Step::Leases,
        ];
        cases.push((Config::default(), Some(file.as_bytes().to_vec()), steps));
    }
    let mut seen = Seen::default();
    check(&cases, &mut seen)?;
    assert_eq!(seen.panics, 0);

    Ok(())
}

#[test]
fn random_sequences_match_go() -> Res {
    let seconds = std::env::var("AGH_FUZZ_SECS").map_or(Ok(0), |v| v.parse::<u64>())?;
    let mut seed = std::env::var("AGH_FUZZ_SEED").map_or(Ok(1), |v| v.parse::<u64>())?;
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut seen = Seen::default();
    let (mut sequences, mut steps) = (0, 0);
    while sequences < 200 || Instant::now() < end {
        let batch_start = seed;
        let cases: Vec<Case> = (seed..seed + 50).map(random_case).collect();
        seed += 50;
        sequences += cases.len();
        steps += cases.iter().map(|c| c.2.len()).sum::<usize>();
        check(&cases, &mut seen)
            .map_err(|err| format!("seed batch {batch_start}..{}: {err}", seed - 1))?;
    }
    println!(
        "{sequences} sequences, {steps} steps, {} writes, {} Go panics, statuses {:?}",
        seen.replies, seen.panics, seen.statuses
    );

    Ok(())
}

#[test]
fn empty_relay_agent_option_is_not_copied_like_go() -> Res {
    // This packet is byte-for-byte the seed 2026142649, step 7 DHCPDECLINE
    // captured in /tmp/adguardrust-dhcp-fuzz-repro.log. Keep the post-END
    // mutated pad byte too so this remains the exact differential input.
    let mut packet = vec![0; 299];
    packet[..12].copy_from_slice(&[1, 1, 6, 0, 0, 0, 0, 1, 0, 0, 128, 0]);
    packet[12..16].copy_from_slice(&[192, 0, 2, 50]);
    packet[28..34].copy_from_slice(&[2, 0, 0, 0, 0, 5]);
    packet[236..258].copy_from_slice(&[
        99, 130, 83, 99, 53, 1, 4, 50, 4, 192, 0, 2, 50, 12, 0, 82, 0, 1, 2, 97, 98, 255,
    ]);
    packet[272] = 204;

    check(
        &[(Config::default(), None, vec![Step::V4(packet)])],
        &mut Seen::default(),
    )
}

// Go iterates the lease slice while removing earlier entries. With a dynamic
// lease before a same-IP static lease, that can mutate the static lease's
// hostname and then ACK a DHCPDECLINE. Check the resulting lease table too.
#[test]
fn duplicate_ip_decline_uses_go_slice_iteration() -> Res {
    let mut decline = V4::new(4, 2).requested(101).server();
    decline.flags = 0;
    let steps = vec![
        V4::new(1, 2).step(),
        V4::new(1, 5).step(),
        post(ADD, lease(MACS[1], "192.0.2.101", "192-0-2-101")),
        V4::new(1, 6).step(),
        decline.step(),
        Step::Leases,
    ];
    check(&[(Config::default(), None, steps)], &mut Seen::default())
}

/// The routes that read the machine, which the Go harness cannot replace.
#[test]
fn routes_that_read_the_host_have_go_shapes() -> Res {
    let data_dir = temp_dir("agh-dhcp-host")?;
    let settings = settings(&Config::default(), data_dir.clone())?;
    let host = Arc::new(Mock::default());
    let (dhcp, _) = open(&settings, &host)?;
    host.gone.store(false, Ordering::SeqCst);
    let body = |method: &str, path: &str, body: &str| {
        dhcp.handle_http(method, path, body.as_bytes())
            .map(|r| (r.status, String::from_utf8_lossy(&r.body).into_owned()))
    };
    assert_eq!(
        body("GET", "/control/dhcp/interfaces", ""),
        Some((
            200,
            concat!(
                r#"{"oracle0":{"name":"oracle0","hardware_address":"00:00:5e:00:53:ff","#,
                r#""flags":"up|broadcast|multicast","gateway_ip":"","#,
                r#""ipv4_addresses":["192.0.2.2"],"ipv6_addresses":["2001:db8::1"]}}"#,
                "\n"
            )
            .to_owned()
        ))
    );
    assert_eq!(
        body(
            "POST",
            "/control/dhcp/find_active_dhcp",
            r#"{"interface":"oracle0"}"#
        ),
        Some((
            200,
            concat!(
                r#"{"v4":{"other_server":{"found":"no"},"static_ip":{"static":"yes"}},"#,
                r#""v6":{"other_server":{"found":"no"}}}"#,
                "\n"
            )
            .to_owned()
        ))
    );
    assert_eq!(body("GET", "/control/dhcp/find_active_dhcp", ""), None);
    std::fs::remove_dir_all(data_dir)?;

    Ok(())
}
