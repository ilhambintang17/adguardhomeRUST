//! Differential tests for `collections`, `location`, `null_bool`, and `schedule`.
#![expect(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::cmp::Ordering;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration as StdDuration, SystemTime, UNIX_EPOCH};

use agh_base::duration::Duration;
use agh_json::collections::{SortedMap, UniqChecker, coalesce_slice};
use agh_json::location::Location;
use agh_json::schedule::{DayRange, Weekly};
use agh_json::{Base64, GoSlice, NullBool, Value, json_struct, marshal, unmarshal};
use jiff::Timestamp;

mod common;

use common::{Oracle, Rng, compare};

#[derive(Default)]
struct UnixTime {
    sec: i64,
    nsec: u32,
}

json_struct! {
    encode UnixTime = "main"."unixTime" {
        sec: "sec",
        nsec: "nsec",
    }
}

#[derive(Default)]
struct MapOp {
    op: &'static str,
    key: String,
    val: i64,
}

json_struct! {
    encode MapOp = "main"."mapOp" {
        op: "op",
        key: "key",
        val: "val",
    }
}

#[derive(Default)]
struct SchedReq {
    op: &'static str,
    name: String,
    unix: Vec<i64>,
    times: Vec<UnixTime>,
    config: RawJson,
    data: Base64<Vec<u8>>,
    bool_val: bool,
    str_lists: Vec<Vec<String>>,
    int_lists: Vec<Vec<i64>>,
    slices: Vec<GoSlice<String>>,
    map_ops: Vec<MapOp>,
    reverse: bool,
}

/// Raw JSON bytes written directly as a JSON value.
#[derive(Default)]
struct RawJson(Vec<u8>);

impl agh_json::Encode for RawJson {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), agh_json::Error> {
        if self.0.is_empty() {
            out.extend_from_slice(b"null");
        } else {
            out.extend_from_slice(&self.0);
        }

        Ok(())
    }
}

json_struct! {
    encode SchedReq = "main"."request" {
        op: "op",
        name: "name",
        unix: "unix",
        times: "times",
        config: "config",
        data: "data",
        bool_val: "bool",
        str_lists: "str_lists",
        int_lists: "int_lists",
        slices: "slices",
        map_ops: "map_ops",
        reverse: "reverse",
    }
}

fn ok_json(v: impl agh_json::Encode) -> Vec<u8> {
    let mut out = b"{\"ok\":".to_vec();
    agh_json::append(&mut out, &v).unwrap();
    out.push(b'}');

    out
}

fn err_json(msg: &str) -> Vec<u8> {
    let mut out = b"{\"err\":".to_vec();
    agh_json::append(&mut out, &msg).unwrap();
    out.push(b'}');

    out
}

#[derive(Default)]
struct LocPoint {
    offset: i32,
    year: i32,
    month: i32,
    day: i32,
    hour: i32,
    minute: i32,
    second: i32,
    weekday: i32,
}

json_struct! {
    encode LocPoint = "main"."locPoint" {
        offset: "offset",
        year: "year",
        month: "month",
        day: "day",
        hour: "hour",
        minute: "minute",
        second: "second",
        weekday: "weekday",
    }
}

#[derive(Default)]
struct LocRes {
    name: String,
    points: Vec<LocPoint>,
}

json_struct! {
    encode LocRes = "main"."locRes" {
        name: "name",
        points: "points",
    }
}

#[derive(Default)]
struct WeeklyRes {
    results: Vec<bool>,
    json: String,
}

json_struct! {
    encode WeeklyRes = "main"."weeklyRes" {
        json: "json",
        results: "results",
    }
}

#[derive(Default)]
struct NullBoolRes {
    str_val: String,
    json: String,
}

json_struct! {
    encode NullBoolRes = "main"."nullBoolRes" {
        json: "json",
        str_val: "str",
    }
}

fn location_answer(loc: &Location, unix: &[i64]) -> Vec<u8> {
    let points = unix
        .iter()
        .map(|&sec| {
            let offset = loc.offset(sec);
            let dt = loc.at(Timestamp::from_second(sec).unwrap());

            LocPoint {
                offset,
                year: i32::from(dt.year()),
                month: i32::from(dt.month()),
                day: i32::from(dt.day()),
                hour: i32::from(dt.hour()),
                minute: i32::from(dt.minute()),
                second: i32::from(dt.second()),
                weekday: i32::from(dt.weekday().to_sunday_zero_offset()),
            }
        })
        .collect();

    ok_json(LocRes {
        name: loc.name().to_owned(),
        points,
    })
}

fn sys_time(sec: i64, nsec: u32) -> SystemTime {
    if sec >= 0 {
        UNIX_EPOCH + StdDuration::new(sec.cast_unsigned(), nsec)
    } else if nsec == 0 {
        UNIX_EPOCH - StdDuration::new(sec.unsigned_abs(), 0)
    } else {
        UNIX_EPOCH - StdDuration::new((-1 - sec).cast_unsigned(), 1_000_000_000 - nsec)
    }
}

fn weekly_answer(w: &Weekly, times: &[UnixTime]) -> Vec<u8> {
    let results = times
        .iter()
        .map(|t| w.contains(sys_time(t.sec, t.nsec)))
        .collect();
    let json = String::from_utf8(marshal(w).unwrap()).unwrap();

    ok_json(WeeklyRes { results, json })
}

fn sample_unix_points() -> Vec<i64> {
    vec![
        -62_135_596_800, // 0001-01-01T00:00:00Z
        -2_208_988_800,  // 1900-01-01T00:00:00Z
        -932_515_200,    // 1940-06-14T00:00:00Z
        -1,
        0,
        1,
        1_325_239_200, // 2011-12-30 Pacific/Apia
        1_609_459_200, // 2021-01-01T00:00:00Z
        1_717_200_000, // 2024-06-01
        // Europe/Rome spring forward 2026-03-29 01:00Z (02:00 CET -> 03:00 CEST)
        1_774_745_999,
        1_774_746_000,
        1_774_746_001,
        // Europe/Rome fall back 2026-10-25 01:00Z (03:00 CEST -> 02:00 CET)
        1_792_889_999,
        1_792_890_000,
        1_792_891_800,
        1_792_893_600,
        1_792_953_000,
        // Beyond TZif explicit transitions (extend string)
        2_524_608_000,   // 2050-01-01T00:00:00Z
        2_540_246_400,   // 2050-07-01T00:00:00Z
        4_070_908_800,   // 2099-01-01T00:00:00Z
        253_402_207_200, // max jiff Timestamp (~9999-12-30)
    ]
}

fn check_locations(oracle: &mut Oracle, names: &[String], unix: &[i64]) {
    let reqs: Vec<_> = names
        .iter()
        .map(|name| SchedReq {
            op: "load_location",
            name: name.clone(),
            unix: unix.to_vec(),
            ..SchedReq::default()
        })
        .collect();

    compare(
        oracle,
        &reqs,
        |r| marshal(r).unwrap(),
        |r| match Location::load(&r.name) {
            Ok(loc) => location_answer(&loc, &r.unix),
            Err(err) => err_json(&err.to_string()),
        },
        |r| format!("load_location {:?}", r.name),
    );
}

#[test]
fn location_load_and_errors() {
    let mut oracle = Oracle::start("schedule", &[]);
    let unix = sample_unix_points();

    let mut names: Vec<String> = [
        "",
        "UTC",
        "Local",
        "Europe/Rome",
        "Europe/Brussels",
        "America/New_York",
        "Asia/Tokyo",
        "Australia/Lord_Howe",
        "Pacific/Apia",
        "Pacific/Kiritimati",
        "Etc/GMT-3",
        "Etc/GMT+3",
        "Etc/GMT0",
        "CET",
        "Factory",
        "posix/Europe/Rome",
        "europe/rome",
        "NoSuch/Zone",
        "../x",
        "a/../b",
        "a..b",
        "/etc/localtime",
        "\\foo",
        "Europe",
        ".",
        "Europe/Rome/",
        "Europe/Rome/sub",
        "a\0b",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    names.push("a".repeat(300));

    check_locations(&mut oracle, &names, &unix);

    // Hosts without this file use the database in the program.
    check_locations(&mut oracle, &["EST5EDT".to_owned()], &unix);
}

#[test]
fn location_embedded_matches_go() {
    let mut oracle = Oracle::start("schedule", &[]);

    // The database in the program is the one that the Go program has inside.
    let req = SchedReq {
        op: "tzdata",
        ..SchedReq::default()
    };
    compare(
        &mut oracle,
        &[req],
        |r| marshal(r).unwrap(),
        |_| ok_json(Base64(Location::embedded_database().to_vec())),
        |_| "the database".to_owned(),
    );

    let answer = oracle
        .ask(&[br#"{"op":"tzdata_names"}"#.to_vec()])
        .remove(0);
    let mut names = Value::Null;
    agh_json::unmarshal(&answer, &mut names).unwrap();
    let Value::Object(names) = names else {
        panic!("bad answer");
    };
    let Some(Value::Array(names)) = names.get("ok") else {
        panic!("bad answer");
    };
    assert!(names.len() > 500);

    // Every 37 days and 7 hours from 1900 to 2100, and a time when some
    // releases of the database differ.
    let mut unix = sample_unix_points();
    unix.extend((-2_208_988_800..4_102_444_800).step_by(37 * 86_400 + 7 * 3_600));
    unix.push(1_793_663_308);
    let reqs: Vec<_> = names
        .iter()
        .map(|name| {
            let Value::String(name) = name else {
                panic!("bad name");
            };

            SchedReq {
                op: "load_embedded",
                name: name.clone(),
                unix: unix.clone(),
                ..SchedReq::default()
            }
        })
        .collect();
    for reqs in reqs.chunks(50) {
        compare(
            &mut oracle,
            reqs,
            |r| marshal(r).unwrap(),
            |r| location_answer(&Location::load_embedded(&r.name).unwrap(), &r.unix),
            |r| format!("load_embedded {:?}", r.name),
        );
    }
    assert!(Location::load_embedded("europe/rome").is_none());
}

#[test]
fn location_errno_texts() {
    let mut oracle = Oracle::start("schedule", &[]);
    let reqs: Vec<_> = (1..=133)
        .map(|n| SchedReq {
            op: "errno",
            unix: vec![n],
            ..SchedReq::default()
        })
        .collect();

    compare(
        &mut oracle,
        &reqs,
        |r| marshal(r).unwrap(),
        |r| {
            let err = std::io::Error::from_raw_os_error(i32::try_from(r.unix[0]).unwrap());

            ok_json(Location::errno_text(&err))
        },
        |r| format!("errno {}", r.unix[0]),
    );
}

#[test]
fn location_local_tz_env() {
    // Subprocess runs with clean TZ and starts its own oracle inheriting it.
    if let Ok(kind) = std::env::var("AGH_LOC_CHILD") {
        let unix = sample_unix_points();
        let mut oracle = Oracle::start("schedule", &[]);
        if kind == "local" {
            let req = SchedReq {
                op: "local",
                unix: unix.clone(),
                ..SchedReq::default()
            };
            compare(
                &mut oracle,
                &[req],
                |r| marshal(r).unwrap(),
                |r| location_answer(&Location::local(), &r.unix),
                |_| format!("local TZ={:?}", std::env::var_os("TZ")),
            );
        } else if kind == "zoneinfo" {
            let names = [
                "Custom/Rome".to_owned(),
                "Custom/BadV4".to_owned(),
                "Custom/Corrupt".to_owned(),
                "Custom/Dir".to_owned(),
                "Custom/Rome/Sub".to_owned(),
                "Europe/Rome".to_owned(),
                "Europe/Brussels".to_owned(),
                "America/New_York".to_owned(),
                "Missing/Zone".to_owned(),
                "Custom/Loop".to_owned(),
                "Custom/Huge".to_owned(),
                "Custom/Compressed".to_owned(),
                "Nope/Zone".to_owned(),
                "Cuba".to_owned(),
                "../escape".to_owned(),
            ];
            check_locations(&mut oracle, &names, &unix);
        }

        return;
    }

    let exe = std::env::current_exe().unwrap();
    let tz_cases: &[Option<&str>] = &[
        None,
        Some(""),
        Some(":"),
        Some("UTC"),
        Some(":UTC"),
        Some("Europe/Rome"),
        Some(":Europe/Rome"),
        Some("/etc/localtime"),
        Some(":/etc/localtime"),
        Some("/usr/share/zoneinfo/America/New_York"),
        Some(":/usr/share/zoneinfo/Europe/Brussels"),
        Some("NoSuchZone"),
        Some(":/nonexistent/zone"),
    ];

    for tz in tz_cases {
        let mut cmd = Command::new(&exe);
        cmd.arg("--exact")
            .arg("location_local_tz_env")
            .arg("--nocapture")
            .env("AGH_LOC_CHILD", "local");
        match tz {
            None => _ = cmd.env_remove("TZ"),
            Some(val) => _ = cmd.env("TZ", val),
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "TZ={tz:?} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }
}

/// Makes a zip file of files with their compression methods.
fn zip(files: &[(&str, &[u8], u16)]) -> Vec<u8> {
    let len = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
    let short = |n: usize| u16::try_from(n).unwrap().to_le_bytes();

    let mut out = Vec::new();
    let mut central = Vec::new();
    for &(name, data, method) in files {
        let off = out.len();
        out.extend_from_slice(b"PK\x03\x04\x14\0\0\0");
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&len(data.len()));
        out.extend_from_slice(&len(data.len()));
        out.extend_from_slice(&short(name.len()));
        out.extend_from_slice(&[0; 2]);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        central.extend_from_slice(b"PK\x01\x02\x14\0\x14\0\0\0");
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&len(data.len()));
        central.extend_from_slice(&len(data.len()));
        central.extend_from_slice(&short(name.len()));
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&len(off));
        central.extend_from_slice(name.as_bytes());
    }

    let off = out.len();
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&short(files.len()));
    out.extend_from_slice(&short(files.len()));
    out.extend_from_slice(&len(central.len()));
    out.extend_from_slice(&len(off));
    out.extend_from_slice(&[0; 2]);

    out
}

#[test]
fn location_zoneinfo_env() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("agh_zoneinfo_test");
    _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("Custom/Dir")).unwrap();
    fs::create_dir_all(dir.join("Europe")).unwrap();

    // Valid TZif (Europe/Rome) under Custom/Rome.
    if let Ok(rome) = fs::read("/usr/share/zoneinfo/Europe/Rome") {
        fs::write(dir.join("Custom/Rome"), &rome).unwrap();
    }
    // Override system Europe/Rome with UTC data to verify ZONEINFO precedence.
    if let Ok(utc) = fs::read("/usr/share/zoneinfo/UTC") {
        fs::write(dir.join("Europe/Rome"), &utc).unwrap();
    }
    // TZif version '4' (rejected by Go, accepted by newer tzcode) and corrupt data.
    let mut v4 = *b"TZif4\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    v4[4] = b'4';
    fs::write(dir.join("Custom/BadV4"), v4).unwrap();
    fs::write(dir.join("Custom/Corrupt"), b"not a tzif").unwrap();
    // Corrupt Europe/Brussels in ZONEINFO must fall back to system zoneinfo.
    fs::write(dir.join("Europe/Brussels"), b"not a tzif").unwrap();

    std::os::unix::fs::symlink("Loop", dir.join("Custom/Loop")).unwrap();
    fs::write(dir.join("Custom/Huge"), vec![0; (10 << 20) + 1]).unwrap();

    // ZONEINFO may also name an uncompressed zip file.
    let utc = fs::read("/usr/share/zoneinfo/UTC").unwrap();
    let rome = fs::read("/usr/share/zoneinfo/Europe/Rome").unwrap();
    let good = zip(&[
        ("Custom/Rome", &rome, 0),
        ("Europe/Rome", &utc, 0),
        ("Europe/Brussels", b"not a tzif", 0),
        ("Custom/Compressed", &rome, 8),
    ]);
    fs::write(dir.join("good.zip"), &good).unwrap();
    fs::write(dir.join("garbage.zip"), b"not a zip file, only some text").unwrap();
    fs::write(dir.join("short.zip"), b"PK").unwrap();
    fs::write(dir.join("cut.zip"), &good[good.len() - 22..]).unwrap();
    fs::create_dir(dir.join("folder.zip")).unwrap();

    let goroot = Command::new("go").args(["env", "GOROOT"]).output().unwrap();
    let goroot = String::from_utf8(goroot.stdout).unwrap();
    let mut sources = vec![
        dir.clone(),
        "/nonexistent/zoneinfo_dir".into(),
        Path::new(goroot.trim()).join("lib/time/zoneinfo.zip"),
    ];
    for name in ["good", "garbage", "short", "cut", "folder", "missing"] {
        sources.push(dir.join(format!("{name}.zip")));
    }

    let exe = std::env::current_exe().unwrap();
    for zinfo in &sources {
        let out = Command::new(&exe)
            .arg("--exact")
            .arg("location_local_tz_env")
            .arg("--nocapture")
            .env("AGH_LOC_CHILD", "zoneinfo")
            .env("ZONEINFO", zinfo)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "ZONEINFO={zinfo:?} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    _ = fs::remove_dir_all(&dir);
}

#[test]
fn schedule_and_collections_oracle() {
    let mut oracle = Oracle::start("schedule", &[]);

    // 1. Weekly::empty and Weekly::full.
    let times = [
        UnixTime { sec: 0, nsec: 0 },
        UnixTime {
            sec: 1_609_459_200,
            nsec: 0,
        },
        UnixTime {
            sec: 1_609_459_200,
            nsec: 999_999_999,
        },
        UnixTime {
            sec: 1_792_915_200,
            nsec: 500_000_000,
        },
    ];
    let empty_req = SchedReq {
        op: "weekly_empty",
        times: times
            .iter()
            .map(|t| UnixTime {
                sec: t.sec,
                nsec: t.nsec,
            })
            .collect(),
        ..SchedReq::default()
    };
    compare(
        &mut oracle,
        &[empty_req],
        |r| marshal(r).unwrap(),
        |r| weekly_answer(&Weekly::empty(), &r.times),
        |_| "weekly_empty".to_owned(),
    );

    let full_req = SchedReq {
        op: "weekly_full",
        times: times
            .iter()
            .map(|t| UnixTime {
                sec: t.sec,
                nsec: t.nsec,
            })
            .collect(),
        ..SchedReq::default()
    };
    compare(
        &mut oracle,
        &[full_req],
        |r| marshal(r).unwrap(),
        |r| weekly_answer(&Weekly::full(), &r.times),
        |_| "weekly_full".to_owned(),
    );

    // 2. Weekly JSON config + Contains + validation errors.
    let rome_times = vec![
        // 2026-10-25 (Sunday) in Europe/Rome: 09:14, 09:15, 19:30, 20:30 CET/CEST
        UnixTime {
            sec: 1_792_916_040,
            nsec: 0,
        },
        UnixTime {
            sec: 1_792_916_100,
            nsec: 0,
        },
        UnixTime {
            sec: 1_792_953_000,
            nsec: 0,
        },
        UnixTime {
            sec: 1_792_956_600,
            nsec: 0,
        },
        // 2026-03-29 (Sunday) DST spring-forward in Europe/Rome: 00:59Z..08:15Z
        UnixTime {
            sec: 1_774_745_999,
            nsec: 999_999_999,
        },
        UnixTime {
            sec: 1_774_746_000,
            nsec: 0,
        },
        UnixTime {
            sec: 1_774_768_500,
            nsec: 0,
        },
        // Boundaries around 00:00..00:01 on Friday 2021-01-01
        UnixTime {
            sec: 1_609_459_200,
            nsec: 0,
        },
        UnixTime {
            sec: 1_609_459_259,
            nsec: 999_999_999,
        },
        UnixTime {
            sec: 1_609_459_260,
            nsec: 0,
        },
    ];

    let configs: &[&[u8]] = &[
        b"null",
        b"{}",
        br#"{"time_zone":"Europe/Rome","sun":{"start":33300000,"end":73800000}}"#,
        br#"{"time_zone":"Europe/Brussels","sun":{"start":43200000,"end":50400000}}"#,
        br#"{"time_zone":"UTC","fri":{"start":0,"end":60000}}"#,
        br#"{"time_zone":"UTC","fri":{"start":0,"end":86400000}}"#,
        br#"{"time_zone":"Etc/GMT-3","fri":{"start":43200000,"end":50400000}}"#,
        br#"{"time_zone":"bad_timezone"}"#,
        br#"{"time_zone":"Europe"}"#,
        br#"{"sun":{"start":-3600000,"end":3600000}}"#,
        br#"{"sun":{"start":3600000,"end":-3600000}}"#,
        br#"{"mon":{"start":32400000,"end":32400000}}"#,
        br#"{"tue":{"start":7200000,"end":3600000}}"#,
        br#"{"wed":{"start":86400000,"end":172800000}}"#,
        br#"{"thu":{"start":0,"end":172800000}}"#,
        br#"{"fri":{"start":1000,"end":3600000}}"#,
        br#"{"sat":{"start":0,"end":1000}}"#,
        br#"{"sun":{"start":0.5,"end":60000}}"#,
        br#"{"time_zone":"bad","sun":{"start":1000,"end":2000}}"#,
    ];

    let reqs: Vec<_> = configs
        .iter()
        .map(|cfg| SchedReq {
            op: "weekly_config",
            config: RawJson(cfg.to_vec()),
            times: rome_times
                .iter()
                .map(|t| UnixTime {
                    sec: t.sec,
                    nsec: t.nsec,
                })
                .collect(),
            ..SchedReq::default()
        })
        .collect();

    compare(
        &mut oracle,
        &reqs,
        |r| marshal(r).unwrap(),
        |r| {
            let mut w = Weekly::default();
            match unmarshal(&r.config.0, &mut w) {
                Ok(()) => weekly_answer(&w, &r.times),
                Err(err) => err_json(&err.to_string()),
            }
        },
        |r| format!("weekly_config {}", String::from_utf8_lossy(&r.config.0)),
    );

    // 3. Weekly::from_config direct oracle checks (minutes & sub-minutes).
    let mut rng = Rng(42);
    let mut rand_reqs = Vec::new();
    for _ in 0..200 {
        let tz = *rng.pick(&["UTC", "Europe/Rome", "America/New_York", "bad/tz"]);
        let start_ms = (rng.below(30) as i64 - 2) * 3_600_000 + (rng.below(3) as i64) * 1000;
        let end_ms = (rng.below(30) as i64 - 2) * 3_600_000 + (rng.below(3) as i64) * 1000;
        let cfg =
            format!("{{\"time_zone\":\"{tz}\",\"sun\":{{\"start\":{start_ms},\"end\":{end_ms}}}}}");
        rand_reqs.push(SchedReq {
            op: "weekly_config",
            config: RawJson(cfg.into_bytes()),
            times: rome_times
                .iter()
                .map(|t| UnixTime {
                    sec: t.sec,
                    nsec: t.nsec,
                })
                .collect(),
            ..SchedReq::default()
        });
    }
    compare(
        &mut oracle,
        &rand_reqs,
        |r| marshal(r).unwrap(),
        |r| {
            let mut w = Weekly::default();
            match unmarshal(&r.config.0, &mut w) {
                Ok(()) => weekly_answer(&w, &r.times),
                Err(err) => err_json(&err.to_string()),
            }
        },
        |r| format!("weekly_rand {}", String::from_utf8_lossy(&r.config.0)),
    );

    // 4. NullBool oracle checks.
    let nb_inputs: &[&[u8]] = &[
        b"",
        b"null",
        b"true",
        b"false",
        b"invalid",
        b"\"true\"",
        b" null ",
        b"\xff\x00\x07",
        b"TRUE",
    ];
    let nb_reqs: Vec<_> = nb_inputs
        .iter()
        .map(|data| SchedReq {
            op: "null_bool",
            data: Base64(data.to_vec()),
            ..SchedReq::default()
        })
        .collect();
    compare(
        &mut oracle,
        &nb_reqs,
        |r| marshal(r).unwrap(),
        |r| match NullBool::from_json(&r.data.0) {
            Ok(nb) => ok_json(NullBoolRes {
                str_val: nb.as_str().to_owned(),
                json: String::from_utf8(marshal(&nb).unwrap()).unwrap(),
            }),
            Err(err) => err_json(&err.to_string()),
        },
        |r| format!("null_bool {}", r.data.0.escape_ascii()),
    );

    let bool_reqs = [false, true].map(|b| SchedReq {
        op: "bool_to_null_bool",
        bool_val: b,
        ..SchedReq::default()
    });
    compare(
        &mut oracle,
        &bool_reqs,
        |r| marshal(r).unwrap(),
        |r| ok_json(NullBool::from(r.bool_val).as_str()),
        |r| format!("bool_to_null_bool {}", r.bool_val),
    );

    // 5. UniqChecker oracle checks (strings and integers).
    let str_cases: &[&[&[&str]]] = &[
        &[&[]],
        &[&["a", "b", "c"]],
        &[&["b", "a", "b"]],
        &[&["z", "a", "m"], &["a", "z", "k"]],
        &[&["a", "a", "a"], &["b"], &["b"]],
    ];
    let uniq_str_reqs: Vec<_> = str_cases
        .iter()
        .map(|lists| SchedReq {
            op: "uniq_str",
            str_lists: lists
                .iter()
                .map(|l| l.iter().map(|s| (*s).to_owned()).collect())
                .collect(),
            ..SchedReq::default()
        })
        .collect();
    compare(
        &mut oracle,
        &uniq_str_reqs,
        |r| marshal(r).unwrap(),
        |r| {
            let mut uc = UniqChecker::default();
            for (i, l) in r.str_lists.iter().enumerate() {
                if i == 0 {
                    uc.add(l.iter().cloned());
                } else {
                    let mut other = UniqChecker::default();
                    other.add(l.iter().cloned());
                    uc = uc.merge(other);
                }
            }
            match uc.validate() {
                Ok(()) => ok_json(None::<bool>),
                Err(err) => err_json(&err.to_string()),
            }
        },
        |r| format!("uniq_str {:?}", r.str_lists),
    );

    let int_cases: &[&[&[i64]]] = &[&[&[1, 2, 3]], &[&[3, 1, 3]], &[&[10, -5, 2], &[-5, 10, 0]]];
    let uniq_int_reqs: Vec<_> = int_cases
        .iter()
        .map(|lists| SchedReq {
            op: "uniq_int",
            int_lists: lists.iter().map(|l| l.to_vec()).collect(),
            ..SchedReq::default()
        })
        .collect();
    compare(
        &mut oracle,
        &uniq_int_reqs,
        |r| marshal(r).unwrap(),
        |r| {
            let mut uc = UniqChecker::default();
            for (i, l) in r.int_lists.iter().enumerate() {
                if i == 0 {
                    uc.add(l.iter().copied());
                } else {
                    let mut other = UniqChecker::default();
                    other.add(l.iter().copied());
                    uc = uc.merge(other);
                }
            }
            match uc.validate() {
                Ok(()) => ok_json(None::<bool>),
                Err(err) => err_json(&err.to_string()),
            }
        },
        |r| format!("uniq_int {:?}", r.int_lists),
    );

    // 6. coalesce_slice oracle checks.
    let coalesce_cases: Vec<Vec<GoSlice<String>>> = vec![
        vec![],
        vec![GoSlice::NIL, GoSlice::NIL],
        vec![
            GoSlice::NIL,
            GoSlice::from(vec![]),
            GoSlice::from(vec!["a".into()]),
        ],
        vec![
            GoSlice::from(vec!["x".into()]),
            GoSlice::from(vec!["y".into()]),
        ],
    ];
    let coal_reqs: Vec<_> = coalesce_cases
        .into_iter()
        .map(|slices| SchedReq {
            op: "coalesce_slice",
            slices,
            ..SchedReq::default()
        })
        .collect();
    compare(
        &mut oracle,
        &coal_reqs,
        |r| marshal(r).unwrap(),
        |r| ok_json(coalesce_slice(r.slices.iter().cloned())),
        |r| format!("coalesce_slice {:?}", r.slices),
    );

    // 7. SortedMap oracle checks (default Ord and reverse custom comparator).
    let ops = || {
        vec![
            MapOp {
                op: "get",
                key: "a".into(),
                val: 0,
            },
            MapOp {
                op: "set",
                key: "c".into(),
                val: 3,
            },
            MapOp {
                op: "set",
                key: "a".into(),
                val: 1,
            },
            MapOp {
                op: "set",
                key: "b".into(),
                val: 2,
            },
            MapOp {
                op: "set",
                key: "b".into(),
                val: 20,
            },
            MapOp {
                op: "get",
                key: "b".into(),
                val: 0,
            },
            MapOp {
                op: "range",
                key: String::new(),
                val: 0,
            },
            MapOp {
                op: "del",
                key: "missing".into(),
                val: 0,
            },
            MapOp {
                op: "del",
                key: "a".into(),
                val: 0,
            },
            MapOp {
                op: "range",
                key: String::new(),
                val: 0,
            },
            MapOp {
                op: "clear",
                key: String::new(),
                val: 0,
            },
            MapOp {
                op: "range",
                key: String::new(),
                val: 0,
            },
        ]
    };
    let map_reqs = [false, true].map(|reverse| SchedReq {
        op: "sorted_map",
        map_ops: ops(),
        reverse,
        ..SchedReq::default()
    });
    compare(
        &mut oracle,
        &map_reqs,
        |r| marshal(r).unwrap(),
        |r| {
            let mut m: SortedMap<String, i64> = if r.reverse {
                SortedMap::new(|a, b| b.cmp(a))
            } else {
                SortedMap::default()
            };
            let mut out = Vec::new();
            for op in &r.map_ops {
                match op.op {
                    "set" => m.insert(op.key.clone(), op.val),
                    "get" => {
                        let got = m.get(&op.key).copied();
                        out.push(agh_json::Value::Array(vec![
                            agh_json::Value::Bool(got.is_some()),
                            agh_json::Value::Number(got.unwrap_or(0) as f64),
                        ]));
                    }
                    "del" => _ = m.remove(&op.key),
                    "clear" => m.clear(),
                    "range" => {
                        let entries: Vec<_> = m
                            .iter()
                            .map(|(k, &v)| {
                                agh_json::Value::Array(vec![
                                    agh_json::Value::String(k.clone()),
                                    agh_json::Value::Number(v as f64),
                                ])
                            })
                            .collect();
                        out.push(if entries.is_empty() {
                            agh_json::Value::Null
                        } else {
                            agh_json::Value::Array(entries)
                        });
                    }
                    other => panic!("bad op {other}"),
                }
            }

            ok_json(out)
        },
        |r| format!("sorted_map reverse={}", r.reverse),
    );

    // Unused Ordering import guard if reverse uses cmp directly:
    let _ = Ordering::Equal;
}

// ---------------------------------------------------------------------------
// Ported tests from internal/aghalg and internal/schedule.
// ---------------------------------------------------------------------------

#[test]
fn test_null_bool_marshal_json() {
    for (in_val, want) in [
        (NullBool::Null, b"null".as_slice()),
        (NullBool::True, b"true"),
        (NullBool::False, b"false"),
    ] {
        let got = marshal(&in_val).unwrap();
        assert_eq!(got, want);
    }

    #[derive(Default)]
    struct Wrap {
        a: NullBool,
    }
    json_struct! {
        encode Wrap = "aghalg_test"."wrap" { a: "A" }
    }
    let got = marshal(&Wrap { a: NullBool::True }).unwrap();
    assert_eq!(got, br#"{"A":true}"#);
}

#[test]
fn test_null_bool_unmarshal_json() {
    for (data, want_err, want) in [
        (b"".as_slice(), "", NullBool::Null),
        (b"null", "", NullBool::Null),
        (b"true", "", NullBool::True),
        (b"false", "", NullBool::False),
        (
            b"invalid",
            r#"unmarshaling json data into aghalg.NullBool: bad value "invalid""#,
            NullBool::Null,
        ),
    ] {
        let mut got = NullBool::Null;
        match NullBool::from_json(data) {
            Ok(v) => {
                assert_eq!(want_err, "");
                got = v;
            }
            Err(err) => assert_eq!(err.to_string(), want_err),
        }
        assert_eq!(got, want);
    }

    #[derive(Default)]
    struct Wrap {
        a: NullBool,
    }
    json_struct! {
        decode Wrap = "aghalg_test"."wrap" { a: "A" }
    }
    let mut got = Wrap::default();
    unmarshal(br#"{"A":true}"#, &mut got).unwrap();
    assert_eq!(got.a, NullBool::True);
}

#[test]
fn test_sorted_map_ported() {
    let mut m: SortedMap<String, i64> = SortedMap::default();
    let letters: Vec<String> = (0..10u8)
        .map(|i| String::from(char::from(b'a' + i)))
        .collect();
    let mut nums = Vec::new();
    for (i, r) in letters.iter().enumerate() {
        m.insert(r.clone(), i as i64);
        nums.push(i as i64);
    }

    let got_letters: Vec<_> = m.iter().map(|(k, _)| k.clone()).collect();
    let got_nums: Vec<_> = m.iter().map(|(_, &v)| v).collect();
    assert_eq!(got_letters, letters);
    assert_eq!(got_nums, nums);

    assert_eq!(m.get(&letters[0]), Some(&nums[0]));

    let last = letters.last().unwrap();
    m.remove(last);
    assert_eq!(m.get(last), None);

    m.clear();
    assert_eq!(m.iter().count(), 0);
}

#[test]
fn test_weekly_contains_ported() {
    let base_time: i64 = 1_609_459_200; // 2021-01-01T00:00:00Z (Friday)
    let other_time = base_time + 86_400; // Saturday

    let rome_schedule = {
        let mut days = [DayRange::default(); 7];
        days[0] = DayRange {
            start: Duration::HOUR * 9 + Duration::MINUTE * 15,
            end: Duration::HOUR * 20 + Duration::MINUTE * 30,
        };
        Weekly::from_config("Europe/Rome", days).unwrap()
    };

    let base_schedule = {
        let mut days = [DayRange::default(); 7];
        days[5] = DayRange {
            start: Duration::HOUR * 12,
            end: Duration::HOUR * 14,
        };
        Weekly::from_config("UTC", days).unwrap()
    };

    let all_day_schedule = {
        let mut days = [DayRange::default(); 7];
        days[5] = DayRange {
            start: Duration::ZERO,
            end: Duration::HOUR * 24,
        };
        Weekly::from_config("UTC", days).unwrap()
    };

    let one_min_schedule = {
        let mut days = [DayRange::default(); 7];
        days[5] = DayRange {
            start: Duration::ZERO,
            end: Duration::MINUTE,
        };
        Weekly::from_config("UTC", days).unwrap()
    };

    // 2026-10-25 in Europe/Rome (CET = UTC+1 after 03:00 CEST -> 02:00 CET)
    let rome_t = |hour: i64, min: i64| -> SystemTime {
        // 2026-10-25T00:00:00Z = 1_792_886_400; after 02:00 CET (01:00Z), offset is +1h.
        let sec = 1_792_886_400 + (hour - 1) * 3600 + min * 60;
        sys_time(sec, 0)
    };

    let cases = [
        ("empty", Weekly::empty(), sys_time(base_time, 0), false),
        (
            "same_day_all_day",
            all_day_schedule.clone(),
            sys_time(base_time, 0),
            true,
        ),
        (
            "same_day_inside",
            base_schedule.clone(),
            sys_time(base_time + 13 * 3600, 0),
            true,
        ),
        (
            "same_day_outside",
            base_schedule.clone(),
            sys_time(base_time + 11 * 3600, 0),
            false,
        ),
        (
            "same_day_last_second",
            all_day_schedule.clone(),
            sys_time(base_time + 24 * 3600 - 1, 0),
            true,
        ),
        (
            "other_day_all_day",
            all_day_schedule,
            sys_time(other_time, 0),
            false,
        ),
        (
            "other_day_inside",
            base_schedule.clone(),
            sys_time(other_time + 13 * 3600, 0),
            false,
        ),
        (
            "other_day_outside",
            base_schedule,
            sys_time(other_time + 11 * 3600, 0),
            false,
        ),
        (
            "one_minute_beginning",
            one_min_schedule.clone(),
            sys_time(base_time, 0),
            true,
        ),
        (
            "one_minute_end",
            one_min_schedule.clone(),
            sys_time(base_time + 59, 999_999_999),
            true,
        ),
        (
            "one_minute_past_end",
            one_min_schedule,
            sys_time(base_time + 60, 0),
            false,
        ),
        (
            "dst_transition_before",
            rome_schedule.clone(),
            rome_t(9, 14),
            false,
        ),
        (
            "dst_transition_left_border",
            rome_schedule.clone(),
            rome_t(9, 15),
            true,
        ),
        (
            "dst_transition_inside",
            rome_schedule.clone(),
            rome_t(19, 30),
            true,
        ),
        (
            "dst_transition_right_border",
            rome_schedule,
            rome_t(20, 30),
            false,
        ),
    ];

    for (name, sched, t, want) in cases {
        assert_eq!(sched.contains(t), want, "case {name}");
    }
}

#[test]
fn test_weekly_validate_and_day_range_ported() {
    let cases = [
        ("empty", DayRange::default(), ""),
        (
            "valid",
            DayRange {
                start: Duration::HOUR,
                end: Duration::HOUR * 2,
            },
            "",
        ),
        (
            "valid_end_max",
            DayRange {
                start: Duration::ZERO,
                end: Duration::HOUR * 24,
            },
            "",
        ),
        (
            "start_negative",
            DayRange {
                start: Duration::HOUR * -1,
                end: Duration::HOUR * 2,
            },
            "weekday Sunday: bad day range: start -1h0m0s is negative",
        ),
        (
            "end_negative",
            DayRange {
                start: Duration::ZERO,
                end: Duration::HOUR * -1,
            },
            "weekday Sunday: bad day range: end -1h0m0s is negative",
        ),
        (
            "start_equal_end",
            DayRange {
                start: Duration::HOUR,
                end: Duration::HOUR,
            },
            "weekday Sunday: bad day range: start 1h0m0s is greater or equal to end 1h0m0s",
        ),
        (
            "start_greater_end",
            DayRange {
                start: Duration::HOUR * 2,
                end: Duration::HOUR,
            },
            "weekday Sunday: bad day range: start 2h0m0s is greater or equal to end 1h0m0s",
        ),
        (
            "start_equal_max",
            DayRange {
                start: Duration::HOUR * 24,
                end: Duration::HOUR * 48,
            },
            "weekday Sunday: bad day range: start 24h0m0s is greater or equal to 24h0m0s",
        ),
        (
            "end_greater_max",
            DayRange {
                start: Duration::ZERO,
                end: Duration::HOUR * 48,
            },
            "weekday Sunday: bad day range: end 48h0m0s is greater than 24h0m0s",
        ),
        (
            "start_seconds",
            DayRange {
                start: Duration::SECOND,
                end: Duration::HOUR,
            },
            "weekday Sunday: bad day range: start 1s isn't rounded to minutes",
        ),
        (
            "end_seconds",
            DayRange {
                start: Duration::ZERO,
                end: Duration::SECOND,
            },
            "weekday Sunday: bad day range: end 1s isn't rounded to minutes",
        ),
    ];

    for (name, range, want_err) in cases {
        let mut days = [DayRange::default(); 7];
        days[0] = range;
        let res = Weekly::from_config("UTC", days);
        let got_err = res.err().map_or(String::new(), |e| e.to_string());
        assert_eq!(got_err, want_err, "case {name}");
    }
}

#[test]
fn test_weekly_json_ported() {
    let mut days = [DayRange::default(); 7];
    days[0] = DayRange {
        start: Duration::HOUR * 12,
        end: Duration::HOUR * 14,
    };
    let brussels_weekly = Weekly::from_config("Europe/Brussels", days).unwrap();

    let brussels_json = br#"{
  "sun": {
    "end": 50400000,
    "start": 43200000
  },
  "time_zone": "Europe/Brussels"
}"#;

    let cases: &[(&str, &[u8], &str, Weekly)] = &[
        (
            "empty",
            b"",
            "unexpected end of JSON input",
            Weekly::default(),
        ),
        ("null", b"null", "", Weekly::default()),
        (
            "brussels_sunday",
            brussels_json,
            "",
            brussels_weekly.clone(),
        ),
        (
            "start_equal_end",
            br#"{"sun":{"end":32400000,"start":32400000}}"#,
            "weekday Sunday: bad day range: start 9h0m0s is greater or equal to end 9h0m0s",
            Weekly::default(),
        ),
        (
            "start_negative",
            br#"{"sun":{"end":3600000,"start":-3600000}}"#,
            "weekday Sunday: bad day range: start -1h0m0s is negative",
            Weekly::default(),
        ),
        (
            "bad_time_zone",
            br#"{"time_zone":"bad_timezone"}"#,
            "unknown time zone bad_timezone",
            Weekly::default(),
        ),
        (
            "bad_json",
            br#"{"bad":"json",}"#,
            "invalid character '}' looking for beginning of object key string",
            Weekly::default(),
        ),
    ];

    for &(name, data, want_err, ref want) in cases {
        let mut w = Weekly::default();
        let got_err = unmarshal(data, &mut w)
            .err()
            .map_or(String::new(), |e| e.to_string());
        assert_eq!(got_err, want_err, "case {name}");
        assert_eq!(&w, want, "case {name}");
    }

    let encoded = marshal(&brussels_weekly).unwrap();
    let mut roundtrip = Weekly::default();
    unmarshal(&encoded, &mut roundtrip).unwrap();
    assert_eq!(roundtrip, brussels_weekly);
}
