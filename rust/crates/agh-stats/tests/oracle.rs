//! Differential test against `internal/stats`, see `rust/oracle/stats/diff`,
//! and the exchange of `stats.db` files with Go in both directions.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../agh-base/tests/common/mod.rs"]
mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use agh_stats::{Config, Entry, IgnoreEngine, ResultCode, Stats, UpstreamStat};
use common::{Args, Op, Outcome, Rng, compare};

fn temp_db() -> PathBuf {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "stats-oracle-{}-{}.db",
        std::process::id(),
        COUNT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);

    path
}

fn open(path: &Path, id: u32, limit: u64, enabled: bool, ignored: &str) -> Stats {
    let list: Vec<String> = if ignored == "-" {
        Vec::new()
    } else {
        ignored.split(',').map(str::to_owned).collect()
    };
    let ignore_enabled = !list.is_empty();

    Stats::new(Config {
        filename: path.to_path_buf(),
        limit: Duration::from_secs(limit * 3600),
        enabled,
        ignored: IgnoreEngine::new(list, ignore_enabled).unwrap(),
        ignored_nil: ignored == "-",
        should_count_client: Box::new(|ids| !ids.iter().any(|s| s.starts_with('x'))),
        unit_id: Some(Box::new(move || id)),
    })
    .unwrap()
}

fn response(r: agh_stats::Response) -> Vec<u8> {
    let mut out = format!("{} ", r.status).into_bytes();
    out.extend(r.body);

    out
}

fn dash(s: &str) -> &str {
    if s == "-" { "" } else { s }
}

fn update(stats: &Stats, f: &[&str]) {
    // Go drops an entry with an unknown result.
    let result = match f[2] {
        "1" => ResultCode::NotFiltered,
        "2" => ResultCode::Filtered,
        "3" => ResultCode::SafeBrowsing,
        "4" => ResultCode::SafeSearch,
        "5" => ResultCode::Parental,
        other => panic!("result {other}"),
    };
    let upstream_stats = f[4..]
        .iter()
        .map(|u| {
            let p: Vec<&str> = u.split(',').collect();

            UpstreamStat {
                address: p[0].to_owned(),
                duration: Duration::from_micros(p[1].parse().unwrap()),
                cached: p[2].contains('c'),
                failed: p[2].contains('e'),
            }
        })
        .collect();
    stats.update(&Entry {
        client: dash(f[0]).to_owned(),
        domain: dash(f[1]).into(),
        upstream_stats,
        result,
        processing_time: Duration::from_micros(f[3].parse().unwrap()),
    });
}

/// Runs the commands and leaves the database in `path`.
fn script_at(path: &Path, text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut stats: Option<Stats> = None;
    for line in text.lines() {
        let (op, rest) = line.split_once(' ').unwrap_or((line, ""));
        let f: Vec<&str> = rest.split_whitespace().collect();
        if op == "open" {
            if let Some(s) = stats.take() {
                s.close().unwrap();
            }
            stats = Some(open(
                path,
                f[0].parse().unwrap(),
                f[1].parse().unwrap(),
                f[2] == "1",
                f[3],
            ));
            continue;
        }
        let s = stats.as_ref().unwrap();
        match op {
            "update" => update(s, &f),
            "stats" => out.extend(response(s.handle_stats(rest.as_bytes()))),
            "top" => {
                let mut ips: Vec<String> = s
                    .top_clients_ip(1000)
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                ips.sort();
                out.extend(format!("top {}\n", ips.join(" ")).into_bytes());
            }
            "count" => {
                out.extend(format!("{}\n", s.should_count(f[0].as_bytes(), &f[1..])).into_bytes())
            }
            "put" => out.extend(response(s.handle_put_config(rest.as_bytes()))),
            "config" => out.extend(response(s.handle_get_config())),
            "reset" => {
                out.extend(response(s.handle_reset()));
                out.push(b'\n');
            }
            other => panic!("unknown command {other:?}"),
        }
    }
    stats.unwrap().close().unwrap();

    out
}

fn script(a: &[Vec<u8>]) -> Outcome {
    let path = temp_db();
    let out = script_at(&path, std::str::from_utf8(&a[0]).unwrap());
    let _ = std::fs::remove_file(path);

    Ok(out)
}

fn read(db: &[u8], id: u32, limit: u64) -> Vec<u8> {
    let path = temp_db();
    std::fs::write(&path, db).unwrap();
    let stats = open(&path, id, limit, true, "-");
    let out = response(stats.handle_stats(b""));
    stats.close().unwrap();
    let _ = std::fs::remove_file(path);

    out
}

const DOMAINS: [&str; 8] = [
    "a.example",
    "b.example",
    "ignored.example",
    "sub.ads.example",
    "пример.рф",
    "a<&>.example",
    "c.example",
    "-",
];

const CLIENTS: [&str; 7] = [
    "192.0.2.1",
    "192.0.2.2",
    "2001:db8::1",
    "cli-1",
    "x-hidden",
    "::ffff:192.0.2.3",
    "-",
];

const UPSTREAMS: [&str; 4] = [
    "127.0.0.1:53",
    "127.0.0.2:53",
    "tls://dns.example:853",
    "https://d.example/dns-query",
];

fn random_update(rng: &mut Rng) -> String {
    let micros = if rng.chance(20) {
        // The mean does not fit in 32 bits.
        5_000_000_000 + rng.below(1_000_000_000) as u64
    } else {
        rng.below(3_000_000) as u64
    };
    let mut s = format!(
        "update {} {} {} {micros}",
        rng.pick(&CLIENTS),
        rng.pick(&DOMAINS),
        1 + rng.below(5),
    );
    for _ in 0..rng.below(3) {
        s.push_str(&format!(
            " {},{},{}",
            rng.pick(&UPSTREAMS),
            rng.below(2_000_000),
            rng.pick(&["-", "-", "-", "c", "e"])
        ));
    }

    s
}

fn random_query(rng: &mut Rng) -> String {
    let hours = |n: usize| (n * 3_600_000).to_string();
    let value = match rng.below(8) {
        0 => hours(1),
        1 => hours(24),
        2 => hours(1 + rng.below(800)),
        3 => (rng.below(10_000_000)).to_string(),
        4 => rng
            .pick(&["abc", "-1", "99999999999999999999", "3600001"])
            .to_owned(),
        _ => return String::new(),
    };

    format!("recent={value}")
}

fn random_put(rng: &mut Rng) -> String {
    let seeds = [
        r#"{"enabled":true,"interval":86400000,"ignored":["a.example"]}"#,
        r#"{"enabled":false,"interval":3600000.9,"ignored":null}"#,
        r#"{"enabled":true,"interval":2592000000,"ignored":[],"ignored_enabled":true}"#,
        r#"{"enabled":null,"interval":3600000,"ignored":["||ads.example^","|.^"]}"#,
        r#"{"interval":31536000001,"ignored":["a","a"],"enabled":true}"#,
        "{}",
    ];
    let tokens = [
        "{",
        "}",
        "[",
        "]",
        "\"",
        ",",
        ":",
        "null",
        "true",
        "1",
        "-",
        "e9",
        "\"enabled\"",
        "\"interval\":",
        "\"ignored_enabled\":false",
        "||a^",
        " ",
    ];
    let body = rng.mutate(&seeds, &tokens);

    String::from_utf8_lossy(&body).replace(['\n', '\r'], " ")
}

const START: u32 = 500_000;

fn random_script(rng: &mut Rng) -> String {
    let limit = *rng.pick(&[&1u64, &24, &48, &168, &192, &720]);
    let ignored = rng
        .pick(&["-", "-", "ignored.example", "||ads.example^,a.example"])
        .to_owned();
    let mut id = START + rng.below(48) as u32;
    let enabled = if rng.chance(10) { 0 } else { 1 };
    let mut lines = vec![format!("open {id} {limit} {enabled} {ignored}")];
    for _ in 0..rng.below(40) {
        lines.push(match rng.below(20) {
            0 | 1 => {
                id = match rng.below(5) {
                    0 => id + limit as u32 + rng.below(3) as u32,
                    1 => id.saturating_sub(rng.below(3) as u32),
                    _ => id + rng.below(30) as u32,
                };
                format!("open {id} {limit} {enabled} {ignored}")
            }
            2 | 3 => format!("stats {}", random_query(rng)),
            4 => "top".to_owned(),
            5 => format!("count {} {}", rng.pick(&DOMAINS), rng.pick(&CLIENTS)),
            6 if rng.chance(3) => format!("put {}", random_put(rng)),
            7 => "config".to_owned(),
            8 if rng.chance(4) => "reset".to_owned(),
            _ => random_update(rng),
        });
    }
    lines.push("stats ".to_owned());
    lines.push("top".to_owned());

    lines.join("\n")
}

fn random(rng: &mut Rng) -> Args {
    vec![random_script(rng).into_bytes()]
}

fn fixed_cases() -> String {
    let scripts = [
        "open 500000 24 1 -\nconfig",
        "open 500000 24 1 -\nput {\"ignored\":null,\"interval\":86400000,\"enabled\":true,\"ignored_enabled\":false}\nconfig",
        "open 500000 24 1 -\nstats \ntop\nconfig",
        "open 500000 24 1 -\nupdate 192.0.2.1 a.example 2 10 127.0.0.1:53,5,- 127.0.0.2:53,7,c\nstats \nreset\nstats \ntop",
        "open 500000 720 1 -\nupdate 192.0.2.1 a.example 1 3000\nopen 500500 720 1 -\nupdate 192.0.2.2 b.example 3 11000\nstats \nstats recent=86400000\nopen 500721 720 1 -\nstats ",
        "open 500000 24 0 -\nupdate 192.0.2.1 a.example 1 3000\nstats ",
        "open 500000 24 1 -\nupdate x-hidden a.example 1 1\nupdate 192.0.2.1 ignored.example 1 1\nput {\"enabled\":true,\"interval\":86400000,\"ignored\":[\"ignored.example\"]}\nstats \nconfig\ncount ignored.example 192.0.2.1\ncount a.example x-1",
        "open 500000 24 1 -\nupdate 192.0.2.1 a.example 1 6000000000\nupdate 192.0.2.1 a.example 1 6000000000\nopen 500001 24 1 -\nupdate 192.0.2.1 a.example 4 4000000000\nstats ",
        "open 500000 24 1 -\nput \nput null\nput {}\nput {\"interval\":1}\nput {\"interval\":3600000}\nput {\"interval\":3600000,\"enabled\":true}\nconfig\nstats recent=7200000",
        // `TestHandleStatsConfig` and `TestStatsCtx_handleStats`.
        "open 500000 24 1 -\nput {\"ignored\":[],\"interval\":3600000,\"enabled\":true,\"ignored_enabled\":false}\nconfig\nput {\"ignored\":[],\"interval\":60000,\"enabled\":true,\"ignored_enabled\":false}\nconfig\nput {\"ignored\":[],\"interval\":31539600000,\"enabled\":true,\"ignored_enabled\":false}\nconfig\nput {\"ignored\":[\"ignor.ed\"],\"interval\":31536000000,\"enabled\":true,\"ignored_enabled\":true}\nconfig\nput {\"ignored\":[],\"interval\":3600000,\"enabled\":null,\"ignored_enabled\":false}\nconfig\n",
        "open 499999 24 1 -\nupdate 192.0.2.9 one.example 1 1\nopen 500000 24 1 -\nupdate 127.0.0.1 two.example 1 180000000\nstats recent=240000\nstats recent=259200000\nstats recent=3600001\nstats \nstats recent=3600000",
    ];

    scripts
        .iter()
        .map(|s| {
            let escaped: String = s
                .bytes()
                .map(|b| match b {
                    b'!'..=b'~' if b != b'%' => char::from(b).to_string(),
                    _ => format!("%{b:02X}"),
                })
                .collect();

            format!("script {escaped}\n")
        })
        .collect()
}

#[test]
fn matches_go() {
    compare(
        "stats/diff",
        &fixed_cases(),
        &[Op {
            name: "script",
            run: script,
            random,
        }],
    );
}

#[test]
fn initial_ignored_config_is_null() {
    let path = temp_db();
    let stats = open(&path, 500_000, 24, true, "-");
    let got = response(stats.handle_get_config());
    stats.close().unwrap();
    let _ = std::fs::remove_file(path);
    assert!(
        got.windows(b"\"ignored\":null".len())
            .any(|window| window == b"\"ignored\":null"),
        "initial GET config should encode Go's nil ignored slice, got {}",
        String::from_utf8_lossy(&got)
    );
}

/// Only updates and new hours, so that the file holds several units.  Go
/// writes its file to the path in the arguments; here is the one Rust wrote.
fn random_interop(rng: &mut Rng) -> Args {
    let limit = *rng.pick(&[&24u64, &48, &720]);
    let mut id = START;
    let mut lines = vec![format!("open {id} {limit} 1 -")];
    for _ in 0..1 + rng.below(60) {
        if rng.chance(8) {
            id += 1 + rng.below(10) as u32;
            lines.push(format!("open {id} {limit} 1 -"));
        } else {
            lines.push(random_update(rng));
        }
    }
    let script = lines.join("\n");
    let path = temp_db();
    script_at(&path, &script);
    let rust_db = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();

    vec![
        script.into_bytes(),
        temp_db().into_os_string().into_encoded_bytes(),
        id.to_string().into_bytes(),
        limit.to_string().into_bytes(),
        rust_db,
    ]
}

fn interop(a: &[Vec<u8>]) -> Outcome {
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    let path = PathBuf::from(text(&a[1]));
    let id = text(&a[2]).parse().unwrap();
    let limit = text(&a[3]).parse().unwrap();
    let go_db = std::fs::read(&path).unwrap();
    std::fs::remove_file(path).unwrap();

    let from_go = read(&go_db, id, limit);
    let from_rust = read(&a[4], id, limit);
    let same = from_go == from_rust;
    let mut out = from_go;
    out.extend(from_rust);
    out.extend(format!("same {same}").into_bytes());

    Ok(out)
}

#[test]
fn database_files_go_both_ways() {
    compare(
        "stats/diff",
        "",
        &[Op {
            name: "interop",
            run: interop,
            random: random_interop,
        }],
    );
}
