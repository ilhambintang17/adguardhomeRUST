//! Comparison with `encoding/json` of Go.
#![expect(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::fmt::Write as _;
use std::io::{self, Read};

use agh_base::duration::Duration;
use agh_json::{
    Base64, Decoder, Encode, Error, GoSlice, Time, Token, Value, append, json_struct, marshal,
};

mod common;
#[path = "common/docs.rs"]
mod docs;
mod shapes;

use common::{Oracle, Rng, compare, fuzz};
use docs::Node;
use shapes::{Shape, new_value};

/// A request to `rust/oracle/json`.
#[derive(Clone, Default)]
struct Request {
    op: &'static str,
    shape: String,
    calls: String,
    data: Base64<Vec<u8>>,
    reads: Vec<usize>,
    fail: bool,
    bits: u64,
    unix: i64,
    nanos: u32,
    offset: i32,
}

json_struct! {
    encode Request = "main"."request" {
        op: "op",
        shape: "shape",
        calls: "calls",
        data: "data",
        reads: "reads",
        fail: "fail",
        bits: "bits",
        unix: "unix",
        nanos: "nanos",
        offset: "offset",
    }
}

impl Request {
    /// Decodes `data` once in the usual way of the HTTP handlers.
    fn decode(shape: &str, data: &[u8]) -> Self {
        Self::stream(shape, "n", data)
    }

    fn stream(shape: &str, calls: &str, data: &[u8]) -> Self {
        // With tokens, Go decodes numbers for `any` in another way.
        let shape = match shape {
            "extra.any" | "extra.containers" | "extra.optional" if calls.contains('t') => {
                "extra.scalars"
            }
            _ => shape,
        };

        Self {
            op: "stream",
            shape: shape.to_owned(),
            calls: calls.to_owned(),
            data: Base64(data.to_vec()),
            ..Self::default()
        }
    }

    fn unmarshal(shape: &str, data: &[u8]) -> Self {
        Self {
            op: "unmarshal",
            ..Self::decode(shape, data)
        }
    }

    fn show(&self) -> String {
        let data = String::from_utf8_lossy(&self.data.0);

        match self.op {
            "stream" => format!(
                "{} {} reads {:?} fail {} of {data:?}",
                self.shape, self.calls, self.reads, self.fail
            ),
            "unmarshal" => format!("{} unmarshal {data:?}", self.shape),
            "string" => format!("string {}", self.data.0.escape_ascii()),
            "time" => format!("time {} {} {}", self.unix, self.nanos, self.offset),
            op => format!("{op} {:#x}", self.bits),
        }
    }

    fn answer(&self) -> Vec<u8> {
        match self.op {
            "stream" => self.answer_stream(),
            "unmarshal" => {
                let mut v = new_value(&self.shape);
                let res = v.unmarshal(&self.data.0);

                encoded(&*v, res)
            }
            "string" => marshaled(marshal(&agh_base::ByteString::from(self.data.0.clone()))),
            "float64" => marshaled(marshal(&f64::from_bits(self.bits))),
            "time" => marshaled(marshal(&Time {
                unix: self.unix,
                nanos: self.nanos,
                offset: self.offset,
            })),
            op => panic!("bad op {op}"),
        }
    }

    fn answer_stream(&self) -> Vec<u8> {
        let mut dec = Decoder::new(Box::new(Chunks {
            data: self.data.0.clone(),
            pos: 0,
            reads: self.reads.clone(),
            next: 0,
            fail: self.fail,
        }) as shapes::Input);

        let mut v: Option<Box<dyn Shape>> = None;
        let mut out = b"{\"ok\":[".to_vec();
        for (i, call) in self.calls.chars().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            if call == 't' {
                out.extend(marshaled(dec.token().map(token)));

                continue;
            }
            if call == 'n' {
                v = Some(new_value(&self.shape));
            }
            let v = v.as_mut().unwrap();
            let res = v.decode_from(&mut dec);
            out.extend(encoded(&**v, res));
        }
        out.extend_from_slice(b"]}");

        out
    }
}

fn token(tok: Token<'_>) -> Vec<u8> {
    let items = match tok {
        Token::Null => vec![Value::Null],
        Token::Bool(b) => vec![Value::Bool(b)],
        Token::Number(n) => vec![Value::String("number".into()), Value::String(n.into())],
        Token::String(s) => vec![Value::String(s.into_owned())],
        Token::Delim(c) => vec![Value::String("delim".into()), Value::String(c.into())],
    };

    marshal(&items).unwrap()
}

fn marshaled(res: Result<Vec<u8>, Error>) -> Vec<u8> {
    let (mut out, data) = match res {
        Ok(data) => (b"{\"ok\":".to_vec(), data),
        Err(err) => (b"{\"err\":".to_vec(), marshal(&err.to_string()).unwrap()),
    };
    out.extend(data);
    out.push(b'}');

    out
}

fn encoded(v: &dyn Shape, res: Result<(), Error>) -> Vec<u8> {
    let mut out = b"{\"ok\":[".to_vec();
    append(&mut out, &res.err().map(|err| err.to_string())).unwrap();
    out.push(b',');
    out.extend(marshaled(v.marshal()));
    if let Ok(indented) = v.indent() {
        out.push(b',');
        append(&mut out, &String::from_utf8(indented).unwrap()).unwrap();
    }
    out.extend_from_slice(b"]}");

    out
}

/// Returns the data in parts, and then the end or an error.
struct Chunks {
    data: Vec<u8>,
    pos: usize,
    reads: Vec<usize>,
    next: usize,
    fail: bool,
}

impl Read for Chunks {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rest = &self.data[self.pos..];
        if rest.is_empty() {
            return if self.fail {
                Err(io::Error::other("read failure"))
            } else {
                Ok(0)
            };
        }

        let mut n = rest.len().min(buf.len());
        if !self.reads.is_empty() {
            n = n.min(self.reads[self.next % self.reads.len()]);
            self.next += 1;
        }
        buf[..n].copy_from_slice(&rest[..n]);
        self.pos += n;

        Ok(n)
    }
}

fn check(oracle: &mut Oracle, requests: &[Request]) {
    compare(
        oracle,
        requests,
        |req| marshal(req).unwrap(),
        Request::answer,
        Request::show,
    );
}

/// Lines of a file with cases, split at tabs.
fn cases(text: &'static str) -> impl Iterator<Item = Vec<&'static str>> {
    text.lines().map(|line| line.split('\t').collect())
}

const SEEDS: &str = include_str!("cases/seeds.tsv");
const HTTP: &str = include_str!("cases/http.tsv");

/// Documents that break the grammar or are close to its limits.
const SYNTAX: &[&[u8]] = &[
    b"",
    b" ",
    b"\n\t\r ",
    b"{",
    b"[",
    b"\"",
    b"-",
    b"t",
    b"tr",
    b"nul",
    b"fals",
    b"truE",
    b"nulL",
    b"falze",
    b"{\"",
    b"{\"a",
    b"{\"a\"",
    b"{\"a\":",
    b"{\"a\":1",
    b"{\"a\":1,",
    b"{\"a\":1,}",
    b"{,}",
    b"{1:2}",
    b"{null:1}",
    b"{\"a\" 1}",
    b"{\"a\":}",
    b"{\"a\":1 \"b\":2}",
    b"{\"a\":1]",
    b"[1",
    b"[1,",
    b"[1,]",
    b"[,1]",
    b"[1 2]",
    b"[1}",
    b"[}",
    b"{]",
    b"]",
    b"}",
    b":",
    b",",
    b"1,2",
    b"1 2",
    b"1x",
    b"01",
    b"-01",
    b"-x",
    b"+1",
    b".1",
    b"1.",
    b"1.x",
    b"1e",
    b"1e+",
    b"1e+x",
    b"1ex",
    b"1.5.5",
    b"1E5",
    b"0e0",
    b"--1",
    b"\"a\x01\"",
    b"\"a\nb\"",
    b"\"\x7f\"",
    b"\"\\x\"",
    b"\"\\\"",
    b"\"\\u\"",
    b"\"\\u123\"",
    b"\"\\u123x\"",
    b"\"\\uD800\\uDC0\"",
    b"\"\\U0041\"",
    b"\"\\'\"",
    b"\"\\`\"",
    b"\"\\ \"",
    b"\"\\\n\"",
    b"\"\\\xff\"",
    b"\"\\\xc3\xa9\"",
    b"\"\\u\xc3\xa9\"",
    b"\"\\u00\xe2\x82\xac\"",
    b"\"\\u12\"",
    b"\"\\u12\\\"",
    b"\"\xff",
    b"\xff",
    b"\xc3",
    b"\xc3\xa9",
    b"\xe2\x80\xa8",
    b"\xef\xbb\xbf{}",
    b"[\xff]",
    b"{\xff",
    b"{\"a\"\xc3\xa9",
    b"[1\xe2\x82\xac]",
    b"'a'",
    b"\\",
    b"/",
    b"//x\n1",
    b"NaN",
    b"\x00",
    b"\x7f",
    b"[\"a\",\x00]",
    b"nullnull",
    b"null null",
    b"{}{}",
    b"[][]",
    b"\"a\"\"b\"",
    b"truefalse",
    b"1true",
    b"{}x",
    b"{} \xff",
    b"tru\xff",
    b"t\xc3\xa9",
    b"{\"a\":1}\x0b",
    b"\xc2\xa01",
];

#[test]
fn fixed() {
    let mut oracle = Oracle::start("json", &[]);
    let mut requests = Vec::new();

    for case in cases(HTTP)
        .chain(cases(SEEDS))
        .chain(cases(include_str!("cases/found.tsv")))
    {
        let (shape, doc) = (case[0], case[1].as_bytes());
        requests.push(Request::decode(shape, doc));
        requests.push(Request::unmarshal(shape, doc));
        // The same document again, merged into the old value.
        requests.push(Request::stream(shape, "ndd", &doc.repeat(2)));
    }

    for doc in SYNTAX {
        for shape in [
            "extra.any",
            "extra.containers",
            "extra.int",
            "extra.strings",
        ] {
            requests.push(Request::decode(shape, doc));
            requests.push(Request::unmarshal(shape, doc));
            for reads in [1, 2, 3] {
                for calls in ["nnn", "tttttt", "tntnt"] {
                    requests.push(Request {
                        reads: vec![reads],
                        ..Request::stream(shape, calls, doc)
                    });
                }
            }
            requests.push(Request {
                fail: true,
                ..Request::stream(shape, "nnt", doc)
            });
        }
    }

    for name in shapes::NAMES {
        for doc in [
            "null",
            "true",
            "1",
            "-1.5",
            "\"\"",
            "\"x\"",
            "[]",
            "{}",
            "[1]",
            "[null]",
            "[[]]",
            "{\"a\":1}",
        ] {
            requests.push(Request::decode(name, doc.as_bytes()));
        }
    }

    // The limit of nesting.
    for n in [9_999, 10_000, 10_001] {
        for (open, close) in [("[", "]"), ("{\"zz\":", "}")] {
            let doc = open.repeat(n) + "1" + &close.repeat(n);
            requests.push(Request::decode("extra.int", doc.as_bytes()));
            requests.push(Request::unmarshal("extra.scalars", doc.as_bytes()));
            requests.push(Request::stream("extra.int", "tn", doc.as_bytes()));
        }
    }

    // Data that is longer than the buffers of the decoder.
    let long = format!("[{}\"\\ud83d\\ude00\u{e9}\"]", "\"abc\", ".repeat(2_000));
    for reads in [vec![], vec![1], vec![7, 64, 1000]] {
        for calls in ["nn", "tnntttt"] {
            requests.push(Request {
                reads: reads.clone(),
                ..Request::stream("extra.strings", calls, long.as_bytes())
            });
        }
    }

    // Found by fuzzing: spare capacity of GoSlice survives across Decode calls.
    requests.push(Request {
        fail: true,
        ..Request::stream(
            "dnsforward.upstreamJSON",
            "nddd",
            b"{\"private_upstream\":[\"127.0.0.1:1\",\"2021-01-01T1:02:03,5-23:59\"],\"upstReam_Dns\":[],\"private_upstream\":{},\"privAte_upstream\":[\"~1/b\",0.1,[\"a\xe2\x82b\",1e309]]}{\n\"private_upstream\":[\"127.0.0.1:1\"],\"upstream_dns\":\t{\n\"upstream_dns\":[128 ,49980000]\t,\"privAte_upstream\":\r[\t-129\r],\"upstream_dns\"\t:42300000,\"A\" :\"2021-01-01T1:02:03,5-23:59\",\"priVAte_upstream\" :\t[-129]}\n,\"PRIVATE_UPSTREAM\":[\"127.0.0.1:1\"\r]}\t\t{\"private_upstream\":[1\n,15897679054,0\r],\"upstream_dns\":[\r],\n\"private_upstream\":\n[ [null ],\t{\n\"private_upstream\":\r65535,\"name\":9.3e12,\r\"Upstream_dns\"\r:-9223372036854775808 ,\"upstream_dns\" : -2839},\"Europe/Rome\",\r\"dark\"],\"private_upstream\" :\"2021-01-01T00:00:00Z\"} ",
        )
    });

    println!("{} fixed cases", requests.len());
    check(&mut oracle, &requests);
}

/// The errors that the Go server has sent to clients.
#[test]
fn recorded_errors() {
    let mut n = 0;
    for case in cases(HTTP) {
        let [shape, doc, want] = case[..] else {
            panic!("bad case {case:?}");
        };
        let mut dec = Decoder::new(Box::new(io::Cursor::new(doc)) as shapes::Input);
        let res = new_value(shape).decode_from(&mut dec);
        let got = res.err().map_or(String::new(), |err| err.to_string());
        assert_eq!(got, want, "{shape} {doc}");
        n += usize::from(!want.is_empty());
    }
    assert_eq!(n, 106);
}

#[test]
fn random_decode() {
    let mut oracle = Oracle::start("json", &[]);
    let seeds: Vec<_> = cases(HTTP)
        .filter(|c| !c[2].contains("EOF"))
        .chain(cases(SEEDS))
        .map(|c| (c[0], Node::parse(c[1].as_bytes())))
        .collect();
    // Half of the inputs are for the types with the largest variety.
    let special: Vec<_> = seeds
        .iter()
        .filter(|(shape, _)| shape.starts_with("extra."))
        .cloned()
        .collect();

    fuzz("decode", |rng| {
        let requests: Vec<_> = (0..1000)
            .map(|_| {
                let pool = if rng.one_in(2) { &seeds } else { &special };
                let (shape, seed) = rng.pick(pool);

                random_request(rng, shape, seed)
            })
            .collect();
        check(&mut oracle, &requests);

        requests.len()
    });
}

fn random_request(rng: &mut Rng, shape: &str, seed: &Node) -> Request {
    let mut names = Vec::new();
    seed.collect_names(&mut names);

    let mut data = Vec::new();
    let mut spaces = rng.one_in(3);
    for _ in 0..=rng.below(3) {
        if rng.one_in(12) {
            data.extend(docs::token_soup(rng));

            continue;
        }

        let mut node = seed.clone();
        for _ in 0..rng.below(6) {
            node.mutate(rng, &names);
        }
        if rng.one_in(20) {
            node = Node::random(rng, &names, 4);
        }
        node.write(rng, spaces, &mut data);
        spaces ^= rng.one_in(4);
    }
    if rng.one_in(4) {
        for _ in 0..=rng.below(2) {
            docs::damage(rng, &mut data);
        }
    }

    if rng.one_in(6) {
        return Request::unmarshal(shape, &data);
    }

    let calls = match rng.below(3) {
        0 => "n".to_owned(),
        1 => (0..=rng.below(4))
            .map(|i| if i == 0 { 'n' } else { *rng.pick(&['n', 'd']) })
            .collect(),
        _ => {
            let first = *rng.pick(&["n", "tn", "ttn", "tttn", "tttttn"]);
            let rest = (0..rng.below(16)).map(|_| *rng.pick(&['t', 't', 't', 't', 'n', 'd']));

            first.chars().chain(rest).collect()
        }
    };
    let reads = match rng.below(4) {
        0 => vec![1],
        1 => (0..=rng.below(3)).map(|_| 1 + rng.below(100)).collect(),
        _ => Vec::new(),
    };

    Request {
        reads,
        fail: rng.one_in(10),
        ..Request::stream(shape, &calls, &data)
    }
}

#[test]
fn random_encode() {
    let mut oracle = Oracle::start("json", &[]);

    fuzz("encode", |rng| {
        let requests: Vec<_> = (0..1000)
            .map(|_| match rng.below(4) {
                0 => Request {
                    op: "string",
                    data: Base64(docs::text(rng)),
                    ..Request::default()
                },
                1 => Request {
                    op: "float64",
                    bits: match rng.below(3) {
                        0 => rng.next(),
                        1 => (rng.next() as i64 >> rng.below(64)) as u64,
                        _ => {
                            let n = (rng.next() >> rng.below(64)) as f64;

                            (n / 10f64.powi(rng.below(40) as i32 - 10)).to_bits()
                        }
                    },
                    ..Request::default()
                },
                2 => Request {
                    op: "time",
                    unix: rng.next() as i64 >> (25 + rng.below(30)),
                    nanos: *rng.pick(&[0, 1, 500_000_000, 123_456_789, 999_999_999, 1_000]),
                    offset: match rng.below(3) {
                        0 => 0,
                        1 => rng.below(200_000) as i32 - 100_000,
                        _ => (rng.below(28) as i32 - 13) * 3600,
                    },
                    ..Request::default()
                },
                _ => {
                    let entry = random_entry(rng);

                    Request::unmarshal("querylog.logEntry", &marshal(&entry).unwrap())
                }
            })
            .collect();
        compare(
            &mut oracle,
            &requests,
            |req| marshal(req).unwrap(),
            |req| {
                if req.shape == "querylog.logEntry" {
                    // The oracle decodes the entry and encodes it again.
                    entry_answer(&req.data.0)
                } else {
                    req.answer()
                }
            },
            Request::show,
        );

        requests.len()
    });
}

/// Returns an entry of the query log.
fn random_entry(rng: &mut Rng) -> shapes::querylog::LogEntry {
    use shapes::filtering::{DnsRewriteResult, QueryResult, ResultRule};

    let text = |rng: &mut Rng| match rng.below(3) {
        0 => String::new(),
        1 => "an.example".to_owned(),
        _ => String::from_utf8_lossy(&docs::text(rng)).into_owned(),
    };
    let addr = |rng: &mut Rng| {
        let s = rng.pick(&[
            "",
            "192.0.2.1",
            "2001:db8::1",
            "::ffff:192.0.2.1",
            "fe80::1%<z>",
        ]);

        agh_base::netip::Addr::from_text(s).unwrap()
    };

    shapes::querylog::LogEntry {
        time: Time {
            unix: rng.below(2_000_000_000) as i64,
            nanos: rng.below(1_000_000_000) as u32,
            offset: (rng.below(24) as i32 - 12) * 1800,
        },
        q_host: text(rng),
        q_type: "A".to_owned(),
        q_class: "IN".to_owned(),
        req_ecs: text(rng),
        client_id: text(rng),
        client_proto: shapes::ClientProto((*rng.pick(&["", "doh", "dot"])).to_owned()),
        upstream: text(rng),
        answer: Base64(docs::text(rng)),
        orig_answer: Base64(docs::text(rng)),
        ip: (*rng.pick(&["127.0.0.1", "2001:db8::1", ""])).to_owned(),
        result: QueryResult {
            dns_rewrite_result: rng.one_in(3).then(|| DnsRewriteResult {
                response: ["1", "28", "5"]
                    .into_iter()
                    .filter(|_| rng.0 & 1 == 0)
                    .map(|t| {
                        (
                            t.to_owned(),
                            GoSlice::from(vec![Value::Null, Value::Number(1.5)]),
                        )
                    })
                    .collect(),
                rcode: rng.below(4) as isize,
            }),
            canon_name: text(rng),
            service_name: text(rng),
            ip_list: if rng.one_in(2) {
                GoSlice::NIL
            } else {
                vec![addr(rng), addr(rng)].into()
            },
            rules: if rng.one_in(2) {
                GoSlice::NIL
            } else {
                vec![
                    None,
                    Some(ResultRule {
                        text: text(rng),
                        ip: addr(rng),
                        filter_list_id: shapes::ApiId(rng.below(3) as i64),
                    }),
                ]
                .into()
            },
            reason: rng.below(12) as u8,
            is_filtered: rng.one_in(2),
        },
        elapsed: Duration(rng.next() as i64 >> 20),
        cached: rng.one_in(2),
        authenticated_data: rng.one_in(2),
    }
}

/// Returns the answer to an entry that was encoded in the right way.
fn entry_answer(entry: &[u8]) -> Vec<u8> {
    struct Raw<'a>(&'a [u8]);

    impl Encode for Raw<'_> {
        fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
            out.extend_from_slice(self.0);

            Ok(())
        }
    }

    let mut indented = Vec::new();
    agh_json::append_indent(&mut indented, &Raw(entry), "  ").unwrap();

    let mut out = String::from("{\"ok\":[null,");
    write!(out, "{{\"ok\":{}}},", String::from_utf8_lossy(entry)).unwrap();
    let mut out = out.into_bytes();
    append(&mut out, &String::from_utf8(indented).unwrap()).unwrap();
    out.extend_from_slice(b"]}");

    out
}
