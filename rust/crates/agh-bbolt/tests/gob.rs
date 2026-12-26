//! The gob form of the statistics units against `encoding/gob`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "tests fail by panicking"
)]
#![allow(dead_code)]

mod common;

use std::time::Instant;

use agh_bbolt::{CountPair, UnitDb};
use common::{Oracle, Rng, TempDir};

fn pairs(rng: &mut Rng) -> Vec<CountPair> {
    let n = [0, 1, 2, 100, 200][rng.below(5)];

    (0..n)
        .map(|_| CountPair {
            name: match rng.below(8) {
                0 => vec![],
                1 => (0..rng.below(300)).map(|_| rng.u64() as u8).collect(),
                _ => format!("host{}.example", rng.below(1000)).into_bytes(),
            },
            count: rng.number(),
        })
        .collect()
}

fn unit(rng: &mut Rng) -> UnitDb {
    UnitDb {
        n_result: (0..[0, 1, 6, 9][rng.below(4)])
            .map(|_| rng.number())
            .collect(),
        domains: pairs(rng),
        blocked_domains: pairs(rng),
        clients: pairs(rng),
        upstreams_responses: pairs(rng),
        upstreams_time_sum: pairs(rng),
        n_total: rng.number(),
        time_avg: rng.number() as u32,
    }
}

#[test]
fn encode_and_decode_same_as_go() {
    let mut go = Oracle::start();
    let mut rng = Rng(2);
    for i in 0..300 {
        let u = if i == 0 {
            UnitDb::default()
        } else {
            unit(&mut rng)
        };
        let want = go.call("enc", &[common::canon(&u).as_bytes()]).unwrap();
        assert_eq!(u.encode(), want, "{u:?}");
        assert_eq!(UnitDb::decode(&want).unwrap(), u);
    }
}

/// Streams of other types: fields to skip and types that do not fit.
fn samples(go: &mut Oracle) -> Vec<Vec<u8>> {
    let text = String::from_utf8(go.call("samples", &[]).unwrap()).unwrap();

    text.lines().map(common::unhex).collect()
}

fn check(go: &mut Oracle, data: &[u8], bad: &mut usize) {
    let want = go.call("dec", &[data]);
    let got = UnitDb::decode(data);
    let same = match (&want, &got) {
        (Ok(w), Ok(g)) => w == common::canon(g).as_bytes(),
        (Err(_), Err(_)) => true,
        _ => false,
    };
    if !same {
        *bad += 1;
        let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
        println!(
            "{hex}\n  go:   {:?}\n  rust: {:?}",
            want.map(|w| String::from_utf8_lossy(&w).into_owned()),
            got.map(|g| common::canon(&g))
        );
    }
}

#[test]
fn decode_same_as_go() {
    let mut go = Oracle::start();
    let mut rng = Rng(3);
    let mut seeds = samples(&mut go);
    let mut bad = 0;
    for s in &seeds {
        check(&mut go, s, &mut bad);
    }
    for line in include_str!("cases/gob.txt").lines() {
        if !line.is_empty() && !line.starts_with('#') {
            check(&mut go, &common::unhex(line), &mut bad);
        }
    }
    assert_eq!(bad, 0, "fixed cases");

    for _ in 0..12 {
        let mut u = unit(&mut rng);
        u.domains.truncate(3);
        u.blocked_domains.truncate(2);
        u.clients.truncate(1);
        u.upstreams_responses.truncate(1);
        u.upstreams_time_sum.truncate(2);
        seeds.push(u.encode());
    }

    let (budget, seed) = common::fuzz_budget();
    let mut rng = Rng(seed);
    let start = Instant::now();
    let mut cases = 0;
    while start.elapsed() < budget && bad == 0 {
        let mut data = seeds[rng.below(seeds.len())].clone();
        for _ in 0..1 + rng.below(5) {
            mutate(&mut rng, &seeds, &mut data);
        }
        check(&mut go, &data, &mut bad);
        cases += 1;
    }
    println!("{cases} random streams, seed {seed}, {bad} differences");
    assert_eq!(bad, 0);
}

/// The lengths of the messages of a stream, if they are all short.
fn messages(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![];
    let mut rest = data;
    while let [first, tail @ ..] = rest {
        let (mut n, mut tail) = (usize::from(*first), tail);
        if n > 0x7f {
            let w = 256 - n;
            if w > 2 || tail.len() < w {
                return vec![];
            }
            n = tail[..w].iter().fold(0, |n, &b| n << 8 | usize::from(b));
            tail = &tail[w..];
        }
        if tail.len() < n {
            return vec![];
        }
        out.push(tail[..n].to_vec());
        rest = &tail[n..];
    }

    out
}

fn join(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![];
    for m in messages {
        let n = m.len();
        match n {
            0..=0x7f => out.push(n as u8),
            0x80..=0xff => out.extend([0xff, n as u8]),
            _ => out.extend([0xfe, (n >> 8) as u8, n as u8]),
        }
        out.extend(m);
    }

    out
}

fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], data: &mut Vec<u8>) {
    // Changes inside a message keep the framing right, so they reach further.
    let mut msgs = messages(data);
    if msgs.is_empty() || rng.chance(5) {
        bytes(rng, seeds, data);
        return;
    }
    match rng.below(8) {
        0 => {
            let i = rng.below(msgs.len());
            msgs.remove(i);
        }
        1 => {
            let other = messages(&seeds[rng.below(seeds.len())]);
            if !other.is_empty() {
                let at = rng.below(msgs.len() + 1);
                msgs.insert(at, other[rng.below(other.len())].clone());
            }
        }
        _ => {
            let i = rng.below(msgs.len());
            bytes(rng, seeds, &mut msgs[i]);
        }
    }
    *data = join(&msgs);
}

fn bytes(rng: &mut Rng, seeds: &[Vec<u8>], data: &mut Vec<u8>) {
    let at = rng.below(data.len() + 1);
    // Small numbers are type ids, field deltas, and lengths.
    let byte = match rng.below(4) {
        0 => rng.below(8) as u8,
        1 => rng.below(64) as u8 * 2,
        2 => [0x7f, 0x80, 0xf7, 0xf8, 0xfe, 0xff][rng.below(6)],
        _ => rng.u64() as u8,
    };
    match rng.below(6) {
        0 | 1 if at < data.len() => data[at] = byte,
        2 if at < data.len() => {
            data.remove(at);
        }
        3 => {
            let other = &seeds[rng.below(seeds.len())];
            let from = rng.below(other.len());
            let to = (from + 1 + rng.below(24)).min(other.len());
            data.splice(at..at, other[from..to].iter().copied());
        }
        4 => data.truncate(at),
        _ => data.insert(at, byte),
    }
}

/// Deep nesting in a skipped value is an error and not a crash.
#[test]
fn deep_values_do_not_overflow_the_stack() {
    // type 65: struct "s" { X 65 }, then a value nested very deeply.
    let def = [
        vec![
            0xff, 0x81, 0x03, 0x01, 0x01, 0x01, b's', 0x01, 0xff, 0x82, 0x00,
        ],
        vec![
            0x01, 0x01, 0x01, 0x01, b'X', 0x01, 0xff, 0x82, 0x00, 0x00, 0x00,
        ],
    ]
    .concat();
    let mut value = vec![0xff, 0x82];
    value.resize(1_000_000, 1);
    let mut data = join(&[def]);
    data.extend([0xfd, 0x0f, 0x42, 0x40]);
    data.extend(value);
    assert!(UnitDb::decode(&data).is_err());
}

/// Many unknown fields of one large type are checked once, not once each.
#[test]
fn large_types_are_checked_once() {
    const FIELDS: usize = 20_000;

    let uint = |out: &mut Vec<u8>, v: usize| {
        if v < 128 {
            out.push(v as u8);
        } else {
            out.extend([0xfd, (v >> 16) as u8, (v >> 8) as u8, v as u8]);
        }
    };
    // The description of a struct with FIELDS fields of one type.
    let def = |id: i64, of: i64| {
        let mut m = vec![];
        uint(&mut m, (id * 2 - 1) as usize);
        // StructT, then no CommonType but Field.
        m.extend([3, 2]);
        uint(&mut m, FIELDS);
        for _ in 0..FIELDS {
            m.extend([1, 1, b'x', 1]);
            uint(&mut m, (of * 2) as usize);
            m.push(0);
        }
        m.extend([0, 0]);
        m
    };
    let mut value = vec![];
    uint(&mut value, 65 * 2);
    value.push(0);
    let mut data = vec![];
    for m in [def(65, 66), def(66, 3), value] {
        uint(&mut data, m.len());
        data.extend(m);
    }
    let start = Instant::now();
    // No field matches, which is an error after all of them are checked.
    let err = UnitDb::decode(&data).unwrap_err();
    assert_eq!(err.to_string(), "gob: type mismatch: no fields matched");
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
}

/// Units that Go wrote, from the file in `AGH_STATS_DB`, read and written back.
#[test]
#[ignore = "needs a stats.db written by AdGuard Home"]
fn real_stats_db() {
    let from = std::env::var("AGH_STATS_DB").unwrap();
    let dir = TempDir::new("real");
    let mut go = Oracle::start();

    // Open the untouched Go fixture first.  The repage cases below verify
    // multiple page sizes, but they must not be the only input Rust reads.
    let original = std::path::Path::new(&from);
    let mut db = common::open(original).unwrap();
    let tx = db.begin().unwrap();
    let names = tx.buckets().unwrap();
    assert!(!names.is_empty(), "original stats.db has no unit buckets");
    for name in &names {
        let data = tx.get(name, &[0]).unwrap().unwrap();
        let unit = UnitDb::decode(&data).unwrap();
        assert_eq!(
            go.call("dec", &[&data]).unwrap(),
            common::canon(&unit).as_bytes(),
            "direct-open Go fixture bucket {:?}",
            String::from_utf8_lossy(name)
        );
    }
    println!("direct-open original stats.db: {} units", names.len());
    drop(tx);
    drop(db);

    for page_size in [4096, 8192, 16384, 65536] {
        let path = dir.file(&format!("stats-{page_size}.db"));
        let page_size_arg = page_size.to_string();
        go.call(
            "repage",
            &[
                from.as_bytes(),
                path.as_os_str().as_encoded_bytes(),
                page_size_arg.as_bytes(),
            ],
        )
        .unwrap();

        let mut db = common::open(&path).unwrap();
        let mut tx = db.begin().unwrap();
        let names = tx.buckets().unwrap();
        assert!(!names.is_empty());
        let mut units = vec![];
        for name in &names {
            let data = tx.get(name, &[0]).unwrap().unwrap();
            let u = UnitDb::decode(&data).unwrap();
            assert_eq!(
                go.call("dec", &[&data]).unwrap(),
                common::canon(&u).as_bytes()
            );
            tx.put(name, &[0], &u.encode()).unwrap();
            units.push(u);
        }
        tx.commit().unwrap();
        drop(db);
        go.dump(&path).unwrap();
        let mut db = common::open(&path).unwrap();
        let tx = db.begin().unwrap();
        for (name, u) in names.iter().zip(&units) {
            assert_eq!(
                UnitDb::decode(&tx.get(name, &[0]).unwrap().unwrap()).unwrap(),
                *u
            );
        }
        println!("page size {page_size}: {} units", units.len());
    }
}
