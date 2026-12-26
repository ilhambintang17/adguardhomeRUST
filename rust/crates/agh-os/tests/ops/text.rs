//! Parsers and texts.

use std::fmt::Write as _;
use std::io::Read as _;

use agh_base::bytestring::lossy;
use agh_base::quote::{quote, quote_slice};
use agh_base::strconv::atoi;
use agh_os::errno::ErrnoText;
use agh_os::exec::{SystemRunner, exit_code, run_with_peek};
use agh_os::glob::match_pattern;
use agh_os::http::{JsonDuration, JsonTime, RequestInfo, user_agent};
use agh_os::ioutil::{LimitedReader, fields, scan_lines};
use agh_os::log::{Format, Level};
use agh_os::os::{find_group, find_user, parse_ps_output};
use agh_os::version::BuildInfo;
use jiff::tz::TimeZone;

use super::log::new_logger;
use super::{fixed_only, int, ok, text};
use crate::common::{Op, Outcome, Rng};

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "errno",
            run: |a| {
                let err = std::io::Error::from_raw_os_error(int(&a[0]) as i32);

                ok(ErrnoText(&err).to_string())
            },
            random: |rng| Some(vec![num(1 + rng.below(140) as i64)]),
        },
        Op {
            name: "exec",
            run: exec,
            random: fixed_only,
        },
        Op {
            name: "fields",
            run: |a| ok(quote_slice(&fields(&a[0]))),
            random: |rng| Some(vec![rng.mutate(FIELDS, FIELD_TOKENS)]),
        },
        Op {
            name: "lines",
            run: lines,
            random: |rng| Some(vec![random_lines(rng)]),
        },
        Op {
            name: "limited_reader",
            run: limited_reader,
            random: |rng| {
                let mut args = vec![num(rng.below(12) as i64), rng.text()];
                for _ in 0..1 + rng.below(5) {
                    args.push(num(1 + rng.below(10) as i64));
                }

                Some(args)
            },
        },
        Op {
            name: "http_log",
            run: http_log,
            random: |rng| {
                let err = rng.pick(&["bad request", "a=b", "\"x\"", "", "é"]);
                Some(vec![
                    rng.pick(&["localhost:3000", "example.com", ""]).into(),
                    rng.pick(&["GET", "POST"]).into(),
                    rng.pick(&["127.0.0.1:1234", "[::1]:4321"]).into(),
                    rng.pick(&["/control/status", "/a?b=c"]).into(),
                    rng.pick(&["/control/status", "/a"]).into(),
                    rng.pick(&["400", "404", "500"]).into(),
                    err.into(),
                ])
            },
        },
        Op {
            name: "ps",
            run: ps,
            random: |rng| {
                let mut args = vec![rng.mutate(PS, PS_TOKENS), rng.pick(NAMES).into()];
                for _ in 0..rng.below(3) {
                    args.push(num([1, 12, 123][rng.below(3)]));
                }

                Some(args)
            },
        },
        Op {
            name: "group",
            run: |a| lookup(find_group(&a[0], text(&a[1]))),
            random: |rng| Some(vec![rng.mutate(GROUPS, DB_TOKENS), rng.pick(NAMES).into()]),
        },
        Op {
            name: "user",
            run: |a| lookup(find_user(&a[0], text(&a[1]))),
            random: |rng| Some(vec![rng.mutate(USERS, DB_TOKENS), rng.pick(NAMES).into()]),
        },
        Op {
            name: "match",
            run: |a| match match_pattern(&a[0], &a[1]) {
                Ok(res) => ok(res.to_string()),
                Err(err) => Err(err.to_string().into()),
            },
            random: |rng| {
                Some(vec![
                    rng.mutate(PATTERNS, PATTERN_TOKENS),
                    rng.mutate(PATHS, PATTERN_TOKENS),
                ])
            },
        },
        Op {
            name: "json_time",
            run: |a| match JsonTime::parse(&a[0]) {
                Ok(t) => ok(t.0.to_string()),
                Err(err) => Err(lossy(err.text().as_bytes()).as_bytes().into()),
            },
            random: |rng| Some(vec![rng.mutate(NUMBERS, NUMBER_TOKENS)]),
        },
        Op {
            name: "json_duration",
            run: |a| match JsonDuration::parse(&a[0]) {
                Ok(d) => ok(d.0.0.to_string()),
                Err(err) => Err(err.text().into()),
            },
            random: |rng| Some(vec![rng.mutate(NUMBERS, NUMBER_TOKENS)]),
        },
        Op {
            name: "format_time",
            run: |a| ok(JsonTime(int(&a[0])).to_string()),
            random: |rng| Some(vec![num(rng.number() as i64)]),
        },
        Op {
            name: "format_duration",
            run: |a| ok(JsonDuration(agh_base::duration::Duration(int(&a[0]))).to_string()),
            random: |rng| Some(vec![num(rng.number() as i64)]),
        },
        Op {
            name: "version",
            run: version,
            random: |rng| {
                let time = if rng.chance(4) {
                    let raw = rng.mutate(
                        &["1766679365", "", "abc"],
                        &["1", "-", "+", "_", " ", "99999"],
                    );
                    lossy(&raw).into_owned().into_bytes()
                } else {
                    num(rng.below(1 << 33) as i64)
                };

                Some(vec![
                    num(rng.below(100) as i64),
                    rng.pick(&["v0.107.60", ""]).into(),
                    rng.pick(&["release", "beta", "development"]).into(),
                    time,
                    rng.pick(&["", "5", "7"]).into(),
                    rng.pick(&["", "softfloat"]).into(),
                    rng.pick(ZONES).into(),
                ])
            },
        },
    ]
}

fn num(n: i64) -> Vec<u8> {
    n.to_string().into()
}

const FIELDS: &[&str] = &[
    "a b c",
    " a  b ",
    "\u{a0}x\u{3000}y\u{85}",
    "\t\n\x0b\x0c\r",
];

const FIELD_TOKENS: &[&str] = &[
    " ", "\t", "\u{85}", "\u{a0}", "\u{1680}", "\u{2000}", "\u{200b}", "\u{2028}", "\u{202f}",
    "\u{205f}", "\u{3000}", "\u{feff}", "x", "é",
];

const NAMES: &[&str] = &["root", "cmd", "nobody", "", "+nis", "a", "/", "."];

const PS: &[&str] = &[
    " 123 ./cmd\n1230 some/path/cmd\n3210 cmd",
    "1 cmd\n12 cmd extra\n-3 cmd\nx cmd\n",
    "12 /\n13 a/\n14 //a//\n15 .",
];

const PS_TOKENS: &[&str] = &[
    "cmd",
    "/",
    " ",
    "\n",
    "\r\n",
    "0",
    "1",
    "-",
    "+",
    "_",
    "9999999999",
    "99999999999999999999",
    "a",
    ".",
];

const GROUPS: &[&str] = &[
    "root:x:0:\nnobody:x:65534:a,b\ncmd:x:12:",
    "# comment\n+nis:x:1:\na:x:x:\n a:x:2: ",
    "a:x\na:x:1\na:x:3:b:c",
];

const USERS: &[&str] = &[
    "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false",
    "#c\ncmd:x:1:x::/:/bin/sh\ncmd:x:x:1::/:\ncmd:x:3:4::/:",
    "a:x:1:2:3:4\na:x:1:2:3:4:5:6",
];

const DB_TOKENS: &[&str] = &[
    ":", "\n", "\r", "x", "0", "1", "-1", "+", "#", " ", "root", "cmd", "nobody", "a", ",",
];

const PATTERNS: &[&str] = &[
    "*",
    "a*b",
    "[a-c]?",
    "[^a]*",
    "\\*",
    "etc/*release*",
    "a[",
    "[]a]",
    "[-]",
    "a?b*c",
    "*[a-",
    "**/x",
    "[\\]a]",
];

const PATTERN_TOKENS: &[&str] = &[
    "*", "?", "[", "]", "^", "-", "\\", "/", "a", "b", "c", "é", "x", "[a-z]", "\u{fffd}",
];

const PATHS: &[&str] = &["abc", "a/b/c", "", "etc/os-release", "é", "]", "-", "aXbYc"];

const NUMBERS: &[&str] = &[
    "0",
    "1234567890123.456",
    "-1.5e3",
    "1e400",
    "null",
    "\"1\"",
    "9223372036854.775807",
    "-9223372036854.775808",
    "9223372036854.7756",
];

const NUMBER_TOKENS: &[&str] = &[
    "0", "1", "9", ".", "e", "E", "-", "+", "_", "x", "p", "inf", "nan", "000", "e-", "00000000",
];

const ZONES: &[&str] = &[
    "UTC",
    "Asia/Jakarta",
    "Asia/Kathmandu",
    "America/New_York",
    "Europe/Dublin",
    "America/Sao_Paulo",
    "Australia/Lord_Howe",
];

fn exec(a: &[Vec<u8>]) -> Outcome {
    let args: Vec<_> = a[2..].iter().map(|a| text(a)).collect();
    let max = int(&a[0]) as usize;
    let res = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run_with_peek(&SystemRunner, max, text(&a[1]), &args));

    ok(match res {
        Ok(()) => "<nil> 0 false".to_owned(),
        Err(err) => {
            let code = exit_code(&err);

            format!("{err} {} {}", code.unwrap_or(0), code.is_some())
        }
    })
}

fn lines(a: &[Vec<u8>]) -> Outcome {
    let mut lines = vec![];
    let mut end = "<nil>".to_owned();
    for line in scan_lines(&a[0]) {
        match line {
            Ok(line) => lines.push(line),
            Err(err) => end = err.to_string(),
        }
    }

    ok(format!("{} {end}", quote_slice(&lines)))
}

fn random_lines(rng: &mut Rng) -> Vec<u8> {
    let mut data = rng.mutate(
        &["a\nb\r\n", "\n\n", "a\r\r\nb"],
        &["\n", "\r", "\r\n", "x"],
    );
    if rng.chance(50) {
        let len = 65_530 + rng.below(10);
        let at = rng.below(data.len() + 1);
        data.splice(at..at, std::iter::repeat_n(b'x', len));
    }

    data
}

fn ps(a: &[Vec<u8>]) -> Outcome {
    let except: Vec<_> = a[2..].iter().map(|a| atoi(a).unwrap()).collect();

    match parse_ps_output(&a[0], text(&a[1]), &except) {
        Ok((largest, count)) => ok(format!("{largest} {count}")),
        Err(err) => Err(err.text().into()),
    }
}

fn lookup(res: Result<i64, agh_base::Error>) -> Outcome {
    match res {
        Ok(id) => ok(id.to_string()),
        Err(err) => Err(err.text().into()),
    }
}

fn version(a: &[Vec<u8>]) -> Outcome {
    let info = BuildInfo {
        version: text(&a[1]),
        channel: text(&a[2]),
        commit_time: &lossy(&a[3]),
        goarm: text(&a[4]),
        gomips: text(&a[5]),
        compiler: "rustc",
        dependencies: "",
    };
    let zone = TimeZone::get(text(&a[6])).unwrap();
    let res = info.verbose(int(&a[0]) as u32, &zone);

    ok(res.replace("Rust version: rustc", "COMPILER"))
}

fn limited_reader(a: &[Vec<u8>]) -> Outcome {
    let mut lr = LimitedReader::new(&*a[1], int(&a[0]) as u64);
    let mut out = String::new();
    for raw in &a[2..] {
        let len = int(raw) as usize;
        let mut buf = vec![0; len];
        match lr.read(&mut buf) {
            Ok(0) if len > 0 => writeln!(out, "0 \"\" EOF").unwrap(),
            Ok(n) => writeln!(out, "{n} {} <nil>", quote(&buf[..n])).unwrap(),
            Err(err) => writeln!(out, "0 \"\" {err}").unwrap(),
        }
    }

    ok(out)
}

fn http_log(a: &[Vec<u8>]) -> Outcome {
    let (l, buf) = new_logger(Level::Info, Format::AdGuard);
    let info = RequestInfo {
        host: text(&a[0]),
        method: text(&a[1]),
        remote_addr: text(&a[2]),
        uri: text(&a[3]),
        path: text(&a[4]),
    };
    let msg = text(&a[6]);
    info.log_error(&l, int(&a[5]) as u16, msg);
    info.log_json_error(&l, &agh_base::Error::msg(msg.to_owned()));
    drop(l);

    ok(format!("{}{}|{}\n", buf.text(), user_agent(), msg))
}
