//! Linux rule-engine performance and resident memory measurement.
#![expect(clippy::expect_used, clippy::unwrap_used, reason = "benchmark process")]

use std::env;
use std::io::Write as _;
use std::time::Instant;

use agh_urlfilter::{DnsEngine, DnsRequest, DnsResult, RuleList};

fn rss_kib() -> u64 {
    let report = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap();
    report
        .lines()
        .find_map(|s| s.strip_prefix("Rss:"))
        .and_then(|v| v.split_ascii_whitespace().next())
        .expect("Rss in /proc/self/smaps_rollup")
        .parse()
        .unwrap()
}

fn run(engine: &DnsEngine, hosts: &[String], rounds: usize, want: bool) -> f64 {
    let mut result = DnsResult::default();
    let mut n = 0;
    let start = Instant::now();
    for _ in 0..rounds {
        for host in hosts {
            engine.match_request_into(&DnsRequest::new(host.as_bytes()), &mut result);
            n += usize::from(result.matched());
        }
    }
    let elapsed = start.elapsed();
    let total = hosts.len() * rounds;
    assert_eq!(n, if want { total } else { 0 });
    elapsed.as_nanos() as f64 / total as f64
}

fn main() {
    let count = env::args()
        .nth(1)
        .map_or(100_000, |arg| arg.parse::<usize>().unwrap());
    assert!(count > 0);
    let base = rss_kib();
    let mut text = Vec::new();
    let mut hostnames = Vec::with_capacity(count);
    for i in 0..count {
        let hostname = format!("ad{i}.blocked.example");
        writeln!(text, "||{hostname}^").unwrap();
        hostnames.push(hostname);
    }
    let engine = DnsEngine::new([RuleList::new(1, text)]).unwrap();
    let indexed = rss_kib();
    let cold = run(&engine, &hostnames, 1, true);
    let warmed = rss_kib();
    let hit = run(&engine, &hostnames, 5, true);
    let miss_hosts: Vec<_> = (0..count)
        .map(|i| format!("ad{i}.allowed.example"))
        .collect();
    let miss = run(&engine, &miss_hosts, 5, false);
    let bytes_per_rule = (warmed.saturating_sub(base) * 1024) as f64 / count as f64;
    println!(
        "rules={} baseline_kib={base} indexed_kib={indexed} warmed_kib={warmed} bytes_per_rule={bytes_per_rule:.2} cold_ns={cold:.1} hit_ns={hit:.1} miss_ns={miss:.1}",
        engine.rules_count(),
    );
}
