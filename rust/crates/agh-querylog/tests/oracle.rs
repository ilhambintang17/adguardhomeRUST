//! Differential test against `internal/querylog`, see
//! `rust/oracle/querylog/diff`.
//!
//! The `search` operation is also the fuzzer of the log line parser: random
//! changes of real lines go into both files and both must answer the same.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../agh-base/tests/common/mod.rs"]
mod common;

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use agh_base::netip::Addr;
use agh_dnsmsg::{Msg, Question};
use agh_querylog::{
    AddParams, Client, Config, DnsRewriteResult, FilterResult, IgnoreEngine, QueryLog, ResultRule,
    RewriteValue,
};
use common::{Args, Op, Outcome, Rng, compare};

static CLIENTS: Mutex<Option<HashMap<String, Client>>> = Mutex::new(None);

fn log() -> &'static QueryLog {
    static LOG: OnceLock<QueryLog> = OnceLock::new();

    LOG.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("querylog-oracle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        QueryLog::new(Config {
            base_dir: dir,
            rotation_interval: Duration::from_secs(365 * 24 * 3600),
            mem_size: 100,
            enabled: true,
            file_enabled: true,
            anonymize_client_ip: false,
            ignored_nil: true,
            ignored: IgnoreEngine::new(Vec::new(), false).unwrap(),
            find_client: Some(Box::new(|ids| {
                let clients = CLIENTS.lock().unwrap();

                Ok(ids
                    .iter()
                    .find_map(|id| clients.as_ref().and_then(|c| c.get(*id)).cloned()))
            })),
        })
        .unwrap()
    })
}

fn text(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap()
}

fn set_clients(spec: &[u8]) {
    let map = String::from_utf8_lossy(spec)
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let [id, name, flags] = f.as_slice() else {
                return None;
            };

            Some((
                (*id).to_owned(),
                Client {
                    name: (*name).to_owned(),
                    ignore_query_log: *flags == "ignore",
                    ..Client::default()
                },
            ))
        })
        .collect();
    *CLIENTS.lock().unwrap() = Some(map);
}

fn response(r: agh_querylog::Response) -> Vec<u8> {
    let mut out = format!("{} ", r.status).into_bytes();
    out.extend(r.body);

    out
}

fn configure(anonymize: bool, ignored: &[u8]) {
    let list: Vec<String> = if ignored.is_empty() {
        Vec::new()
    } else {
        text(ignored).split('\n').map(str::to_owned).collect()
    };
    let mut body = Vec::new();
    body.extend_from_slice(br#"{"ignored":"#);
    agh_json::append_line(&mut body, &list).unwrap();
    body.extend_from_slice(
        format!(r#","interval":31536000000,"enabled":true,"anonymize_client_ip":{anonymize}}}"#)
            .as_bytes(),
    );
    log().handle_put_config(&body);
}

fn clear_files() {
    let _ = std::fs::remove_file(log().path());
    let _ = std::fs::remove_file(log().rotated_path());
}

fn search(a: &[Vec<u8>]) -> Outcome {
    clear_files();
    for (i, path) in [log().path(), log().rotated_path()].iter().enumerate() {
        if !a[i].is_empty() {
            std::fs::write(path, &a[i]).unwrap();
        }
    }
    set_clients(&a[5]);
    configure(a[3] == b"1", &a[4]);

    Ok(response(log().handle_query_log(&a[2])))
}

/// Replaces the current time, which differs between the two programs.
fn mask(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    'outer: while i < b.len() {
        for key in [&br#""T":""#[..], br#""time":""#, br#""oldest":""#] {
            let rest = &b[i..];
            if rest.starts_with(key) && rest.get(key.len()).is_some_and(u8::is_ascii_digit) {
                let value = &rest[key.len()..];
                let end = value.iter().position(|&c| c == b'"').unwrap();
                out.extend_from_slice(key);
                out.extend_from_slice(b"T\"");
                i += key.len() + end + 1;
                continue 'outer;
            }
        }
        out.push(b[i]);
        i += 1;
    }

    out
}

fn value(kind: &str, s: &str) -> RewriteValue {
    match kind {
        "ip" => RewriteValue::Address(Addr::try_parse(s).unwrap()),
        "mx" => RewriteValue::Mx {
            exchange: s.into(),
            preference: 10,
        },
        "srv" => RewriteValue::Srv {
            target: s.into(),
            priority: 1,
            weight: 2,
            port: 3,
        },
        "svcb" => RewriteValue::Svcb {
            params: Some(BTreeMap::from([
                ("b".into(), s.into()),
                ("a".into(), "1".into()),
            ])),
            target: s.into(),
            priority: 7,
        },
        "text" => RewriteValue::Text(s.into()),
        _ => RewriteValue::None,
    }
}

fn filter_result(spec: &[u8]) -> FilterResult {
    let mut r = FilterResult::default();
    for line in text(spec).lines() {
        let f: Vec<&str> = line.splitn(4, ' ').collect();
        match f[0] {
            "reason" => r.reason = f[1].parse().unwrap(),
            "filtered" => r.is_filtered = true,
            "service" => r.service_name = f[1].to_owned(),
            "canon" => r.canon_name = f[1].to_owned(),
            "iplist" => r.ip_list.push(Addr::try_parse(f[1]).unwrap()),
            "rule" => r.rules.push(ResultRule {
                filter_list_id: f[1].parse().unwrap(),
                ip: (f[2] != "-").then(|| Addr::try_parse(f[2]).unwrap()),
                text: f[3].to_owned(),
            }),
            "rcode" => {
                r.dns_rewrite
                    .get_or_insert_with(DnsRewriteResult::default)
                    .rcode = f[1].parse().unwrap();
            }
            "rr" => r
                .dns_rewrite
                .get_or_insert_with(DnsRewriteResult::default)
                .response
                .get_or_insert_with(BTreeMap::new)
                .entry(f[1].parse().unwrap())
                .or_default()
                .push(value(f[2], f[3])),
            other => panic!("unknown result line {other:?}"),
        }
    }

    r
}

fn add(a: &[Vec<u8>]) -> Outcome {
    clear_files();
    set_clients(b"");
    configure(false, b"");

    let question = Msg {
        question: vec![Question {
            name: a[0].clone(),
            qtype: text(&a[1]).parse().unwrap(),
            qclass: text(&a[2]).parse().unwrap(),
        }],
        ..Msg::default()
    };
    let msg = |b: &[u8]| Msg::unpack(b).ok().filter(|_| !b.is_empty());
    let (answer, orig) = (msg(&a[10]), msg(&a[11]));
    let ecs = (!a[3].is_empty()).then(|| {
        let (ip, bits) = text(&a[3]).split_once('/').unwrap();
        let bits: u8 = bits.parse().unwrap();
        // As `net.ParseCIDR`: the address is cut to the prefix.
        let ip = match ip.parse::<IpAddr>().unwrap() {
            IpAddr::V4(v4) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
                IpAddr::V4((u32::from(v4) & mask).into())
            }
            IpAddr::V6(v6) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
                IpAddr::V6((u128::from(v6) & mask).into())
            }
        };

        (ip, bits)
    });
    let proto = ["", "doh", "doq", "dot", "dnscrypt"]
        .into_iter()
        .find(|p| p.as_bytes() == a[6])
        .unwrap();
    // A record that Go rejects is not written.
    let _ = log().add(AddParams {
        question: &question,
        req_ecs: ecs,
        answer: answer.as_ref(),
        orig_answer: orig.as_ref(),
        result: filter_result(&a[12]),
        client_id: text(&a[4]),
        client_ip: text(&a[5]).parse().unwrap(),
        client_proto: proto,
        upstream: text(&a[7]),
        elapsed: Duration::from_nanos(text(&a[8]).parse().unwrap()),
        cached: a[9].contains(&b'c'),
        authenticated_data: a[9].contains(&b'a'),
    });
    log().shutdown().unwrap();

    let mut out = std::fs::read(log().path()).unwrap_or_default();
    out.extend(response(log().handle_query_log(b"")));

    Ok(mask(&out))
}

fn should_log(a: &[Vec<u8>]) -> Outcome {
    set_clients(&a[3]);
    configure(false, &a[2]);
    let ids: Vec<&str> = text(&a[1]).split_whitespace().collect();

    Ok(log().should_log(&a[0], &ids).to_string().into_bytes())
}

fn initial_config(_: &[Vec<u8>]) -> Outcome {
    Ok(response(log().handle_get_config()))
}

fn config(a: &[Vec<u8>]) -> Outcome {
    configure(false, b"");
    let mut out = response(log().handle_put_config(&a[0]));
    out.extend(response(log().handle_get_config()));

    Ok(out)
}

// Generators.

const HOSTS: [&str; 7] = [
    "example.org",
    "test.example.org",
    "xn--d1abbgf6aiiy.xn--p1ai",
    "ignored.example",
    "EXAMPLE.net",
    "a\\.b.example",
    ".",
];

const IPS: [&str; 4] = ["192.0.2.1", "192.0.2.77", "2001:db8::1", "::ffff:192.0.2.9"];

const CLIENT_SPEC: &str = "192.0.2.1 alice ok\ncli-1 Bob ok\n192.0.2.77 eve ignore\n";

/// A DNS response with `n` A records.
fn wire(rcode: u8, ad: bool, n: u8) -> Vec<u8> {
    let mut m = vec![
        0,
        1,
        0x81,
        0x80 | rcode | if ad { 0x20 } else { 0 },
        0,
        1,
        0,
        n,
        0,
        0,
        0,
        0,
    ];
    m.extend_from_slice(b"\x07example\x03org\x00\x00\x01\x00\x01");
    for i in 0..n {
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, i]);
    }

    m
}

fn base64(b: &[u8]) -> String {
    let mut buf = Vec::new();
    agh_json::append_line(&mut buf, &agh_json::Base64(b)).unwrap();

    text(&buf).trim_end().trim_matches('"').to_owned()
}

/// The time of the line number `i`; lines two seconds apart.
fn time(i: usize) -> String {
    format!("2026-03-01T10:{:02}:{:02}.000000001Z", i / 30, i % 30 * 2)
}

fn line(rng: &mut Rng, i: usize) -> String {
    let mut s = format!(
        r#"{{"T":"{}","QH":"{}","QT":"{}","QC":"IN""#,
        time(i),
        rng.pick(&HOSTS).replace('\\', "\\\\"),
        rng.pick(&["A", "AAAA", "HTTPS"]),
    );
    if rng.chance(3) {
        s.push_str(r#","ECS":"192.0.2.0/24""#);
    }
    if rng.chance(3) {
        s.push_str(r#","CID":"cli-1""#);
    }
    s.push_str(&format!(
        r#","CP":"{}""#,
        rng.pick(&["", "doh", "dot", "doq", "dnscrypt"])
    ));
    if rng.chance(2) {
        s.push_str(r#","Upstream":"127.0.0.1:53""#);
    }
    if rng.chance(2) {
        let m = wire(rng.below(4) as u8, rng.chance(2), rng.below(3) as u8);
        s.push_str(&format!(r#","Answer":"{}""#, base64(&m)));
    }
    if rng.chance(5) {
        let m = wire(0, false, rng.below(2) as u8);
        s.push_str(&format!(r#","OrigAnswer":"{}""#, base64(&m)));
    }
    s.push_str(&format!(r#","IP":"{}","Result":{{"#, rng.pick(&IPS)));
    let mut result = Vec::new();
    if rng.chance(6) {
        result.push(r#""DNSRewriteResult":{"Response":{"1":["192.0.2.3"]},"RCode":0}"#.to_owned());
    }
    if rng.chance(4) {
        result.push(r#""ServiceName":"svc""#.to_owned());
    }
    if rng.chance(5) {
        result.push(r#""IPList":["192.0.2.3","::1"],"CanonName":"c.example""#.to_owned());
    }
    if rng.chance(3) {
        result.push(
            r#""Rules":[{"Text":"||x^","FilterListID":5},{"IP":"192.0.2.4","Text":"y"}]"#
                .to_owned(),
        );
    }
    if rng.chance(8) {
        result.push(r#""Rule":"old","FilterID":3,"ReverseHosts":["h"]"#.to_owned());
    }
    if rng.chance(2) {
        result.push(format!(r#""Reason":{}"#, rng.below(13)));
    }
    if rng.chance(3) {
        result.push(r#""IsFiltered":true"#.to_owned());
    }
    s.push_str(&result.join(","));
    s.push_str(&format!(r#"}},"Elapsed":{}"#, rng.below(10_000_000_000)));
    if rng.chance(4) {
        s.push_str(r#","Cached":true"#);
    }
    if rng.chance(4) {
        s.push_str(r#","AD":true"#);
    }
    s.push('}');

    s
}

const TOKENS: [&str; 40] = [
    "{",
    "}",
    "[",
    "]",
    "\"",
    ",",
    ":",
    "null",
    "true",
    "false",
    "0",
    "-1",
    "1e999",
    "\\u0000",
    "\\",
    "\n",
    "\"T\":\"",
    "\"QH\":\"",
    "\"IP\":\"",
    "\"CID\":\"",
    "\"Reason\":",
    "\"Result\":{",
    "\"Rules\":[",
    "\"Text\":\"",
    "\"FilterListID\":",
    "\"Elapsed\":",
    "\"Answer\":\"",
    "\"DNSRewriteResult\":{",
    "\"Response\":",
    "\"RCode\":",
    "\"CP\":\"",
    "example.org",
    "==",
    "192.0.2.1",
    "2026-03-01T10:00:04Z",
    "+01:00",
    "\"Rule\":\"",
    "\"IPList\":[",
    "{}",
    "Ж",
];

fn query(rng: &mut Rng) -> Vec<u8> {
    let mut parts = Vec::new();
    if rng.chance(2) {
        let t = if rng.chance(6) {
            "bad".to_owned()
        } else if rng.chance(2) {
            time(rng.below(40))
        } else {
            // Between two lines.
            format!("2026-03-01T10:00:{:02}Z", rng.below(30) * 2 + 1)
        };
        parts.push(format!("older_than={t}"));
    }
    if rng.chance(3) {
        parts.push(format!(
            "search={}",
            rng.pick(&[
                "example",
                "%22example.org%22",
                "alice",
                "bob",
                "cli-1",
                "192.0.2",
                "%D0%BF%D1%80%D0%B8%D0%BC%D0%B5%D1%80",
                "EXAMPLE",
                "%22",
                "a%5C.b",
                "nothing",
            ])
        ));
    }
    if rng.chance(4) {
        for _ in 0..=rng.below(2) {
            let name = if rng.chance(8) {
                "Bad"
            } else {
                agh_querylog::REASON_NAMES[rng.below(12)]
            };
            parts.push(format!("reason={name}"));
        }
    }
    if rng.chance(4) {
        parts.push(format!(
            "response_status={}",
            rng.pick(&[
                "all",
                "filtered",
                "blocked",
                "blocked_parental",
                "blocked_safebrowsing",
                "blocked_services",
                "safe_search",
                "whitelisted",
                "rewritten",
                "processed",
                "%22all%22",
                "other",
            ])
        ));
    }
    if rng.chance(4) {
        parts.push(format!(
            "limit={}",
            rng.pick(&["0", "1", "3", "500", "-1", "2147483647", "x"])
        ));
    }
    if rng.chance(5) {
        parts.push(format!(
            "offset={}",
            rng.pick(&["0", "1", "3", "100", "2147483647", "-2"])
        ));
    }

    parts.join("&").into_bytes()
}

fn random_search(rng: &mut Rng) -> Args {
    let n = rng.below(14);
    let split = rng.below(n + 1);
    let mut files = [Vec::new(), Vec::new()];
    for i in 0..n {
        let mut s = line(rng, i);
        // Bytes that are not UTF-8 stay, Go reads them too.
        let changed = rng.chance(5).then(|| rng.mutate(&[&s], &TOKENS));
        let s = changed.unwrap_or_else(|| std::mem::take(&mut s).into_bytes());
        let f = usize::from(i < split);
        files[f].extend_from_slice(&s);
        files[f].push(b'\n');
    }
    let [current, rotated] = files;
    let ignored = if rng.chance(4) {
        "ignored.example\n|example.net^"
    } else {
        ""
    };

    vec![
        current,
        rotated,
        query(rng),
        vec![if rng.chance(3) { b'1' } else { b'0' }],
        ignored.into(),
        if rng.chance(2) {
            CLIENT_SPEC.into()
        } else {
            Vec::new()
        },
    ]
}

fn random_result(rng: &mut Rng) -> String {
    let mut r = Vec::new();
    r.push(format!("reason {}", rng.below(12)));
    if rng.chance(3) {
        r.push("filtered".to_owned());
    }
    if rng.chance(4) {
        r.push("service svc<&>".to_owned());
    }
    if rng.chance(4) {
        r.push("canon c.example".to_owned());
    }
    for ip in ["192.0.2.3", "2001:db8::2"] {
        if rng.chance(5) {
            r.push(format!("iplist {ip}"));
        }
    }
    for _ in 0..rng.below(3) {
        r.push(format!(
            "rule {} {} ||a b^$x=\"<>\"",
            rng.below(1000) as i64 - 500,
            rng.pick(&["-", "192.0.2.4", "2001:db8::4"])
        ));
    }
    if rng.chance(4) {
        r.push(format!("rcode {}", rng.below(20)));
    }
    for _ in 0..rng.below(4) {
        let (kind, v) = match rng.below(6) {
            0 => ("ip", "192.0.2.5"),
            1 => ("mx", "mx.example"),
            2 => ("srv", "srv.example"),
            3 => ("svcb", "s.example"),
            4 => ("text", "some <text>"),
            _ => ("none", "-"),
        };
        r.push(format!(
            "rr {} {kind} {v}",
            rng.pick(&["1", "28", "5", "257"])
        ));
    }

    r.join("\n")
}

fn random_add(rng: &mut Rng) -> Args {
    let name = if rng.chance(8) {
        rng.text()
    } else {
        format!("{}{}", rng.pick(&HOSTS), rng.pick(&["", "."])).into_bytes()
    };
    let msg = |rng: &mut Rng| {
        if rng.chance(2) {
            wire(rng.below(6) as u8, rng.chance(2), rng.below(3) as u8)
        } else {
            Vec::new()
        }
    };
    let (answer, orig) = (msg(rng), msg(rng));
    let fields: [String; 8] = [
        rng.pick(&["1", "28", "65", "0", "999"]).to_owned(),
        rng.pick(&["1", "3", "255", "77"]).to_owned(),
        rng.pick(&["", "192.0.2.200/24", "2001:db8:1::5/56", "192.0.2.1/32"])
            .to_owned(),
        rng.pick(&["", "cli-1", "<a>&\u{2028}"]).to_owned(),
        rng.pick(&IPS).to_owned(),
        rng.pick(&["", "doh", "doq", "dot", "dnscrypt"]).to_owned(),
        rng.pick(&["", "127.0.0.1:53", "https://[::1]/dns-query"])
            .to_owned(),
        rng.number().min(i64::MAX as u64).to_string(),
    ];
    let mut args = vec![name];
    args.extend(fields.into_iter().map(String::into_bytes));
    args.push(rng.pick(&["", "c", "a", "ca"]).into());
    args.push(answer);
    args.push(orig);
    args.push(random_result(rng).into_bytes());

    args
}

fn random_should_log(rng: &mut Rng) -> Args {
    vec![
        rng.pick(&HOSTS).into(),
        rng.pick(&["", "cli-1", "x 192.0.2.77", "192.0.2.1"]).into(),
        rng.pick(&[
            "",
            "ignored.example",
            "*.example.org",
            "|.^",
            "||example.net^",
        ])
        .into(),
        CLIENT_SPEC.into(),
    ]
}

fn random_config(rng: &mut Rng) -> Args {
    let seeds = [
        r#"{"enabled":true,"anonymize_client_ip":false,"interval":3600000,"ignored":["a.example"]}"#,
        r#"{"enabled":false,"anonymize_client_ip":true,"interval":7200000.5,"ignored":null}"#,
        r#"{"enabled":true,"anonymize_client_ip":true,"interval":1,"ignored":[],"ignored_enabled":true}"#,
        r#"{"interval":31536000001,"ignored":["a","a"],"enabled":true,"anonymize_client_ip":true}"#,
        r#"{}"#,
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

    vec![rng.mutate(&seeds, &tokens)]
}

fn escape(a: &[u8]) -> String {
    a.iter()
        .map(|&b| match b {
            b'!'..=b'~' if b != b'%' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn case(op: &str, args: &[&[u8]]) -> String {
    let args: Vec<String> = args.iter().map(|a| escape(a)).collect();

    format!("{op} {}\n", args.join(" "))
}

/// The lines of `decode_internal_test.go`.
const GO_DECODE_LINES: [&str; 21] = [
    r#"{"IP":"127.0.0.1","CID":"cli42","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","ECS":"1.2.3.0/24","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Cached":true,"AD":true,"Result":{"IsFiltered":true,"Reason":3,"IPList":["127.0.0.2"],"Rules":[{"FilterListID":42,"Text":"||an.yandex.ru","IP":"127.0.0.2"},{"FilterListID":43,"Text":"||an2.yandex.ru","IP":"127.0.0.3"}],"CanonName":"example.com","ServiceName":"example.org","DNSRewriteResult":{"RCode":0,"Response":{"1":["127.0.0.2"]}}},"Upstream":"https://some.upstream","Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3,"Rule":"||an.yandex.","FilterID":1,"ReverseHosts":["example.com"],"IPList":["127.0.0.1"]},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3,"FilterID":1.5},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":trooe,"Reason":3},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3},"Elapsed":-1}"#,
    r#"{"IP":127001,"T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"12/09/1998T15:00:00.000000+05:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":6,"QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":true,"QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":false,"CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":8,"Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"dog","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":0.9,"Result":{"IsFiltered":true,"Reason":3},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3,"Rule":false},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":true},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3,"ReverseHosts":[{}]},"Elapsed":837429}"#,
    r#"{"IP":"127.0.0.1","T":"2020-11-25T18:55:56.519796+03:00","QH":"an.yandex.ru","QT":"A","QC":"IN","CP":"","Answer":"Qz+BgAABAAEAAAAAAmFuBnlhbmRleAJydQAAAQABwAwAAQABAAAACgAEAAAAAA==","Result":{"IsFiltered":true,"Reason":3,"ReverseHosts":["example.net"],"IPList":[{}]},"Elapsed":837429}"#,
    r#"{"Result":{"ReverseHosts":["example.net","example.org"]}"#,
    r#"{"Result":{"IPList":["127.0.0.1","127.0.0.2","::1","::2"],"Reason":10}}"#,
    r#"{"Result":{"IPList":["127.0.0.1","127.0.0.2","::1","::2"],"Reason":9}}"#,
];

fn fixed_cases() -> String {
    let mut cases = String::new();
    cases.push_str(&case("initial_config", &[]));
    let row = |i: usize, host: &str, reason: u8| {
        format!(
            "{{\"T\":\"{}\",\"QH\":\"{host}\",\"QT\":\"A\",\"QC\":\"IN\",\"CP\":\"\",\"IP\":\"192.0.2.1\",\"Result\":{{\"Reason\":{reason}}},\"Elapsed\":1500000}}\n",
            time(i)
        )
    };
    let rotated: String = [row(0, "a.example", 0), row(1, "b.example", 3)].concat();
    let current: String = [
        row(2, "c.example", 8),
        row(3, "xn--d1abbgf6aiiy.xn--p1ai", 9),
        row(4, "e.example", 1),
    ]
    .concat();
    let mut queries: Vec<String> = [
        "",
        "limit=2",
        "limit=2&offset=1",
        "offset=10",
        "search=c.example",
        "search=%22c.example%22",
        "search=%D0%BF%D1%80%D0%B8%D0%BC%D0%B5%D1%80",
        "reason=FilteredBlackList&reason=Rewrite",
        "reason=NotFilteredNotFound",
        "reason=nope&reason=also",
        "response_status=processed",
        "response_status=nope",
        "older_than=yesterday",
        "older_than=2030-01-01T00:00:00Z",
        "older_than=2000-01-01T00:00:00Z",
    ]
    .map(str::to_owned)
    .to_vec();
    // Every row, and between every two rows.
    for i in 0..5 {
        queries.push(format!("older_than={}", time(i)));
        queries.push(format!("older_than=2026-03-01T10:00:{:02}Z", i * 2 + 1));
    }
    for q in &queries {
        cases.push_str(&case(
            "search",
            &[
                current.as_bytes(),
                rotated.as_bytes(),
                q.as_bytes(),
                b"0",
                b"",
                b"",
            ],
        ));
        // All rows in one file.
        let all = format!("{rotated}{current}");
        cases.push_str(&case(
            "search",
            &[all.as_bytes(), b"", q.as_bytes(), b"0", b"", b""],
        ));
    }

    let odd = [
        r#"{"T":"2026-03-01T10:00:00Z","QH":"legacy","Result":{"IPList":["127.0.0.1","::1"],"Reason":10},"Elapsed":1000}"#,
        r#"{"T":"2026-03-01T10:00:00Z","QH":"rules","Result":{"Rules":[{"Text":"a"},{}],"Reason":3}}"#,
        r#"{"T":"2026-03-01T10:00:00Z","QH":"gap","Result":{"Rules":[{},{"Text":"b"}]}}"#,
        r#"{"T":"2026-03-01T10:00:00Z","QH":"cp","CP":"bad","IP":"192.0.2.1"}"#,
        r#"{"T":"bad","QH":"t"}"#,
        r#"{"T":"2026-03-01T10:00:00+05:30","QH":"b64","Answer":"AAAB!!!!","IP":"x"}"#,
        r#"not json"#,
        r#"{}"#,
    ];
    for o in odd.into_iter().chain(GO_DECODE_LINES) {
        let file = format!("{o}\n");
        cases.push_str(&case(
            "search",
            &[file.as_bytes(), b"", b"", b"1", b"", CLIENT_SPEC.as_bytes()],
        ));
    }
    for body in [
        "",
        "null",
        "{}",
        r#"{"enabled":true}"#,
        r#"{"enabled":true,"anonymize_client_ip":true}"#,
        r#"{"enabled":true,"anonymize_client_ip":true,"interval":3600000}"#,
        r#"{"enabled":true,"anonymize_client_ip":true,"interval":3600000,"ignored":[]}"#,
        r#"{"enabled":true,"anonymize_client_ip":true,"interval":3600000,"ignored":null}"#,
        r#"{"enabled":true,"anonymize_client_ip":true,"interval":3600000,"ignored":["a","A"]}"#,
        r#"{"enabled":1}"#,
        r#"{"interval":"x"}"#,
    ] {
        cases.push_str(&case("config", &[body.as_bytes()]));
    }

    // Found by fuzzing: every byte that is not UTF-8 becomes its own U+FFFD.
    cases.push_str(&case(
        "add",
        &[
            b"b\xe2\x9e.",
            b"1",
            b"1",
            b"",
            b"",
            b"192.0.2.1",
            b"",
            b"",
            b"1",
            b"",
            b"",
            b"",
            b"reason 0",
        ],
    ));

    cases
}

#[test]
fn matches_go() {
    compare(
        "querylog/diff",
        &fixed_cases(),
        &[
            Op {
                name: "initial_config",
                run: initial_config,
                random: |_| Vec::new(),
            },
            Op {
                name: "search",
                run: search,
                random: random_search,
            },
            Op {
                name: "add",
                run: add,
                random: random_add,
            },
            Op {
                name: "should_log",
                run: should_log,
                random: random_should_log,
            },
            Op {
                name: "config",
                run: config,
                random: random_config,
            },
        ],
    );
}
