//! Random client operations and parser inputs, compared with the Go code through
//! `rust/oracle/client/diff`.  `AGH_FUZZ_SECS` sets the time and `AGH_FUZZ_SEED`
//! the seed.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod replay;

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        // xorshift64
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }

    fn some(&mut self, items: &[&str], max: usize) -> Vec<String> {
        (0..self.below(max + 1))
            .map(|_| self.pick(items).to_owned())
            .collect()
    }
}

/// Identifiers that clash and contain each other.
const IDS: &[&str] = &[
    "192.0.2.1",
    "192.0.2.2",
    "192.0.2.200",
    "192.0.2.0/24",
    "192.0.2.1/24",
    "192.0.2.128/25",
    "192.0.2.0/23",
    "0.0.0.0/0",
    "::/0",
    "fe80::1",
    "fe80::1%eth0",
    "fe80::1%eth1",
    "fe80::/16",
    "::ffff:192.0.2.1",
    "aa:aa:aa:aa:aa:aa",
    "AA-AA-AA-AA-AA-AA",
    "bbbb.bbbb.bbbb",
    "02005e100000",
    "00:11:22:33:44:55:66:77",
    "kid",
    "KID",
    "tv-1",
    "bad id",
    "",
    "a.b",
];

/// Characters of addresses and near misses.
const PIECES: &[&str] = &[
    "0", "1", "2", "5", "9", "a", "f", "g", "A", "F", ":", "::", ".", "-", "/", "%", "_", " ", "é",
    "25", "256", "00", "0000", "ff", "24", "33", "129", "eth0", "::ffff:", "\u{0}",
];

fn id(rng: &mut Rng) -> String {
    let mut s = rng.pick(IDS).to_owned();
    match rng.below(4) {
        0 => {
            for _ in 0..=rng.below(3) {
                let mut at = rng.below(s.len() + 1);
                while !s.is_char_boundary(at) {
                    at -= 1;
                }
                if rng.below(2) == 0 && at < s.len() {
                    s.remove(at);
                } else {
                    s.insert_str(at, rng.pick(PIECES));
                }
            }
        }
        1 => {
            s = (0..rng.below(30)).map(|_| rng.pick(PIECES)).collect();
        }
        2 => {
            // Hardware addresses of every length and separator.
            let sep = rng.pick(&[":", "-", ".", ""]);
            let size = if sep == "." { 2 } else { 1 };
            let groups = rng.pick(&["3", "4", "6", "7", "8", "10", "20"]);
            s = (0..groups.parse().unwrap())
                .map(|_| rng.pick(&["0a", "Ff", "00", "1", "g1"]).repeat(size))
                .collect::<Vec<_>>()
                .join(sep);
        }
        _ => {}
    }
    // Go panics on this one, see `HANDOFF.md`.
    if s.len() == 59 {
        s.clear();
    }

    s
}

const IPS: &[&str] = &[
    "192.0.2.1",
    "192.0.2.2",
    "192.0.2.77",
    "192.0.2.200",
    "192.0.3.1",
    "198.51.100.1",
    "fe80::1",
    "fe80::1%eth0",
    "fe80::2%eth1",
    "::ffff:192.0.2.1",
    "2001:db8::1",
];
const NAMES: &[&str] = &["a", "b", "c", "d", ""];
const HOSTS: &[&str] = &["one", "two", ""];
const MACS: &[&str] = &[
    "aa:aa:aa:aa:aa:aa",
    "bb:bb:bb:bb:bb:bb",
    "02:00:5e:10:00:00",
];

fn client(rng: &mut Rng) -> Value {
    let good = &IDS[..22];
    let mut ids = rng.some(good, 3);
    if rng.below(8) == 0 {
        ids.push(id(rng));
    }

    json!({
        "name": rng.pick(NAMES),
        "uid": rng.below(8),
        "ids": ids,
        "tags": rng.some(&["user_child", "os_linux", "device_tv", "nope"], 2),
        "upstreams": if rng.below(2) == 0 {
            rng.some(&["192.0.2.53", "# comment", "", "192.0.2.54", "bad://x"], 2)
        } else {
            Vec::new()
        },
        "use_own_settings": rng.below(2) == 0,
        "filtering_enabled": rng.below(2) == 0,
        "parental_enabled": rng.below(2) == 0,
    })
}

fn storage_case(rng: &mut Rng) -> Vec<Value> {
    let mut ops = vec![json!({"op": "new_storage", "runtime_source_dhcp": rng.below(2) == 0})];
    for _ in 0..40 {
        let ip = rng.pick(IPS);
        ops.push(match rng.below(20) {
            0..=3 => json!({"op": "add", "client": client(rng)}),
            4 => json!({"op": "update", "target": rng.pick(NAMES), "client": client(rng)}),
            5 => json!({"op": "remove", "name": rng.pick(NAMES)}),
            6 => json!({"op": "find", "id": if rng.below(2) == 0 { id(rng) } else { ip.to_owned() }}),
            7 => json!({"op": "find_loose", "ip": ip, "id": id(rng)}),
            8 => json!({"op": "range_by_name"}),
            9 => json!({"op": "apply_filtering", "ip": ip, "client_id": rng.pick(&["kid", "tv-1", ""])}),
            10 => {
                let client_id = rng.pick(&["kid", "tv-1", ""]);
                json!({"op": "custom_upstream_config", "ip": ip, "client_id": client_id})
            }
            11 => json!({"op": "update_common_upstream_config", "timeout_ms": rng.below(3)}),
            12 => json!({"op": "set_dhcp",
                "leases": [{"ip": ip, "host": rng.pick(HOSTS), "mac": rng.pick(MACS)}],
                "host_by_ip": { (rng.pick(IPS)): rng.pick(HOSTS) },
                "mac_by_ip": { (rng.pick(IPS)): rng.pick(MACS) }}),
            13 => json!({"op": "update_dhcp"}),
            14 => json!({"op": "reload_arp",
                "neighbors": if rng.below(4) == 0 {
                    json!([])
                } else {
                    json!([{"ip": ip, "name": rng.pick(HOSTS)}])
                },
                "refresh_err": if rng.below(10) == 0 { "failed" } else { "" }}),
            15 => {
                let mut records = serde_json::Map::new();
                for _ in 0..rng.below(3) {
                    records.insert(rng.pick(IPS).to_owned(), json!([rng.pick(HOSTS), "alias"]));
                }
                json!({"op": "set_hosts", "records": records})
            }
            16 => {
                let info = if rng.below(2) == 0 {
                    json!({"country": rng.pick(HOSTS)})
                } else {
                    Value::Null
                };
                json!({"op": "update_address", "ip": ip, "host": rng.pick(HOSTS), "whois": info})
            }
            17 => json!({"op": "client_runtime", "ip": ip}),
            18 => json!({"op": "range_runtime"}),
            _ => json!({"op": "size"}),
        });
    }
    ops.push(json!({"op": "range_by_name"}));

    ops
}

fn parser_case(rng: &mut Rng) -> Vec<Value> {
    (0..40)
        .map(|_| {
            if rng.below(3) == 0 {
                json!({"op": "set_ids", "ids": ["ok", id(rng)]})
            } else {
                json!({"op": "parse_id", "id": id(rng)})
            }
        })
        .collect()
}

const WHOIS_PIECES: &[&[u8]] = &[
    b"city",
    b"City",
    b"country",
    b"orgname",
    b"org-name",
    b"OrgName",
    b"descr",
    b"netname",
    b"whois",
    b"ReferralServer",
    b"whois://",
    b"C\xc4\xb0TY",
    b":",
    b":",
    b":",
    b":",
    b" ",
    b"\t",
    b"\r",
    b"\x0b",
    b"\xc2\xa0",
    b"\xe2\x80\x83",
    b"\xc2\x85",
    b"\x85",
    b"\xff",
    b"\xc3",
    b"\xc3\xa9",
    b"#",
    b"%",
    b"\n",
    b"\n",
    b"\n",
    b"a",
    b"B",
    b".",
    b"[",
    b"]",
    b"43",
    b"example.test",
    b"::1",
    b"whois.arin.net",
    b"\0",
];

fn whois_case(rng: &mut Rng) -> Vec<Value> {
    (0..30)
        .map(|_| {
            let mut data = Vec::new();
            for _ in 0..rng.below(20) {
                let piece = WHOIS_PIECES[rng.below(WHOIS_PIECES.len())];
                let times = match rng.below(40) {
                    0 => 260,
                    1 => 1100,
                    2 => 126,
                    _ => 1,
                };
                for _ in 0..times {
                    data.extend_from_slice(piece);
                }
            }
            let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
            // Few addresses, so that the cache is used.
            let ip = if rng.below(4) == 0 {
                "192.168.0.1".to_owned()
            } else {
                format!("1.2.{}.{}", rng.below(4), rng.below(250))
            };

            json!({"op": "whois_process", "ip": ip, "data_hex": hex})
        })
        .collect()
}

/// `FindLoose` takes any client whose address matches without its zone, in Go's
/// random map order.  Both answers must be such clients.
fn ambiguous(run: &mut replay::Replay, op: &Value, got: &Value, want: &Value) -> bool {
    let ip = op["ip"].as_str().unwrap();
    let clients = run.op("fuzz", &json!({"op": "range_by_name"}));
    [got, want].into_iter().all(|name| {
        clients.as_array().unwrap().iter().any(|c| {
            c["name"] == *name
                && c["ids"].as_array().unwrap().iter().any(|id| {
                    let id = id.as_str().unwrap();
                    !id.contains('/') && id.split('%').next() == Some(ip)
                })
        })
    })
}

fn start_oracle() -> Child {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap();
    let exe = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("oracle-client-{}", std::process::id()));
    let status = Command::new("go")
        .current_dir(root)
        .args(["build", "-o"])
        .arg(&exe)
        .arg("./rust/oracle/client/diff")
        .status()
        .expect("go is needed for the oracle");
    assert!(status.success(), "the oracle does not build");
    let child = Command::new(&exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::fs::remove_file(&exe).unwrap();

    child
}

#[test]
fn random_operations_give_the_go_results() {
    let secs: u64 = std::env::var("AGH_FUZZ_SECS").map_or(4, |s| s.parse().unwrap());
    let seed = match std::env::var("AGH_FUZZ_SEED") {
        Ok(s) => s.parse().unwrap(),
        Err(_) if secs > 60 => std::time::UNIX_EPOCH.elapsed().unwrap().as_secs(),
        Err(_) => 1,
    };
    let mut rng = Rng(seed | 1);
    let mut oracle = start_oracle();
    let mut stdin = oracle.stdin.take().unwrap();
    let mut stdout = BufReader::new(oracle.stdout.take().unwrap());

    let start = Instant::now();
    let (mut cases, mut ops_count, mut skipped) = (0_u64, 0_u64, 0_u64);
    let mut skipped_ambiguous = 0_u64;
    let mut line = String::new();
    while start.elapsed() < Duration::from_secs(secs) {
        for make in [storage_case, parser_case, whois_case] {
            let ops = make(&mut rng);
            writeln!(stdin, "{}", json!({"ops": ops})).unwrap();
            line.clear();
            assert!(
                stdout.read_line(&mut line).unwrap() > 0,
                "the oracle stopped, seed {seed}, case {ops:?}"
            );
            let reply: Value = serde_json::from_str(&line).unwrap();
            let outs = reply["outs"].as_array().unwrap();
            assert_eq!(outs.len(), ops.len());

            let mut run = replay::Replay::default();
            for (i, (op, want)) in ops.iter().zip(outs).enumerate() {
                if op["op"] == "parse_id" && want == "panic" {
                    skipped += 1;
                    continue;
                }
                let got = run.op("fuzz", op);
                if got != *want && op["op"] == "find_loose" && ambiguous(&mut run, op, &got, want) {
                    skipped_ambiguous += 1;
                    continue;
                }
                assert_eq!(&got, want, "seed {seed}, step {i} of {}", json!(&ops[..=i]));
                ops_count += 1;
            }
            cases += 1;
        }
    }

    drop(stdin);
    let _ = oracle.wait();
    println!(
        "{cases} cases, {ops_count} operations, {skipped} Go panics and {skipped_ambiguous} \
         map-order answers skipped, seed {seed}, 0 differences"
    );
}
