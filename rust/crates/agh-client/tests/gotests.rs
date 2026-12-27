//! The Go tests of `internal/client` and the WHOIS table test, replayed against
//! the results recorded from the Go code.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod replay;

use serde_json::Value;

const GOLDEN: &str = include_str!("../../../oracle/client/gotests.golden.jsonl");

#[test]
fn go_tests_give_the_go_results() {
    let (mut cases, mut ops, mut differences) = (0, 0, Vec::new());
    for line in GOLDEN.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let go_test = case["go_test"].as_str().unwrap();
        let mut run = replay::Replay::default();
        cases += 1;
        for (i, op) in case["ops"].as_array().unwrap().iter().enumerate() {
            ops += 1;
            let got = run.op(go_test, op);
            if got != op["out"] {
                differences.push(format!(
                    "{go_test} {} step {i} {}: got {got}, Go {}",
                    case["case"], op["op"], op["out"]
                ));
            }
        }
    }

    println!("{cases} cases, {ops} operations");
    assert_eq!(cases, 102);
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}
