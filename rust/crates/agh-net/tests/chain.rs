//! Chain verification of random certificate chains against `crypto/x509`, with
//! `rust/oracle/x509chain`.  Run longer with `AGH_FUZZ_SECS`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use agh_net::tls::{CertPool, Time, parse_certificate, verify};
use common::{Oracle, field, items, text, unb64};

/// The error without the current time.
fn strip(s: &str) -> String {
    match s.split_once("current time ") {
        Some((head, tail)) => {
            let tail = tail.split_once(" is ").map_or("", |t| t.1);
            format!("{head}current time _ is {tail}")
        }
        None => s.to_owned(),
    }
}

fn number(v: &agh_json::Value) -> usize {
    String::from_utf8(agh_json::marshal(v).unwrap())
        .unwrap()
        .parse()
        .unwrap()
}

/// Returns the result of Go and of this port for one scenario.
fn case(go: &mut Oracle, seed: u64, profile: &str) -> (String, String) {
    let res = go
        .call(&format!(r#"{{"seed":{seed},"profile":"{profile}"}}"#))
        .unwrap();
    let parse: Vec<&str> = items(field(&res, "parse")).iter().map(text).collect();
    let parsed: Vec<_> = items(field(&res, "certs"))
        .iter()
        .map(|c| parse_certificate(&unb64(text(c))))
        .collect();
    let errors: Vec<String> = parsed
        .iter()
        .map(|p| {
            p.as_ref()
                .err()
                .map(ToString::to_string)
                .unwrap_or_default()
        })
        .collect();
    if parse.iter().any(|e| !e.is_empty()) || errors.iter().any(|e| !e.is_empty()) {
        return (
            format!("parse {}", parse.join("|")),
            format!("parse {}", errors.join("|")),
        );
    }
    let certs: Vec<_> = parsed.into_iter().map(Result::unwrap).collect();
    let pool = |name: &str| {
        let mut pool = CertPool::default();
        for i in items(field(&res, name)) {
            pool.add(certs[number(i)].clone());
        }
        pool
    };
    let got = verify(
        &certs[0],
        text(field(&res, "dns")),
        &pool("roots"),
        &pool("inters"),
        Time::now(),
    );
    (
        strip(text(field(&res, "error"))),
        strip(&got.err().unwrap_or_default()),
    )
}

/// A short name of the outcome, for the distribution of the generated cases.
fn class(error: &str) -> String {
    let end = error.find(['"', '(']).unwrap_or(error.len());
    error[..end].chars().take(110).collect()
}

fn run(profile: &str, first: u64, cases: u64, seconds: Option<u64>) {
    let mut go = Oracle::start_package(&format!("chain-{profile}"), "./rust/oracle/x509chain");
    let start = Instant::now();
    let mut seed = first;
    let mut outcomes = BTreeMap::<String, u64>::new();
    // Differences by direction: only Rust accepts, only Go accepts, other text.
    let mut differences = [0_u64; 3];
    let mut examples = Vec::new();
    loop {
        match seconds {
            Some(s) if start.elapsed() >= Duration::from_secs(s) => break,
            None if seed - first >= cases => break,
            _ => {}
        }
        let (want, got) = case(&mut go, seed, profile);
        if want != got {
            let kind = match (want.is_empty(), got.is_empty()) {
                (false, true) => 0,
                (true, false) => 1,
                _ => 2,
            };
            if differences[kind] < 4 {
                examples.push(format!("seed {seed}\n  go   {want}\n  rust {got}"));
            }
            differences[kind] += 1;
        }
        *outcomes.entry(class(&want)).or_default() += 1;
        seed += 1;
    }
    println!("{profile}: {} cases", seed - first);
    for (name, n) in &outcomes {
        println!("{n:8} {name}");
    }
    assert!(
        differences == [0; 3],
        "{profile}: only Rust accepts {}, only Go accepts {}, other text {}\n{}",
        differences[0],
        differences[1],
        differences[2],
        examples.join("\n")
    );
}

fn seconds() -> Option<u64> {
    std::env::var("AGH_FUZZ_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
}

#[test]
fn policy_chains_as_go() {
    run("policy", 1, 6000, seconds());
}

#[test]
fn name_constraint_chains_as_go() {
    run("names", 1_000_000_000, 6000, seconds());
}

#[test]
fn mixed_chains_as_go() {
    run("mixed", 2_000_000_000, 2000, seconds());
}
