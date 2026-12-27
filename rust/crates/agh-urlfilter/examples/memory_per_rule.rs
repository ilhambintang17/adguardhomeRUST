use std::{error::Error, fs, time::Instant};

use agh_urlfilter::{DnsEngine, DnsRequest, DnsResult, RuleList};

fn main() -> Result<(), Box<dyn Error>> {
    let count = std::env::args()
        .nth(1)
        .map_or(Ok(100_000), |arg| arg.parse::<usize>())?;
    if count == 0 {
        return Err("rule count must be positive".into());
    }

    let baseline = rss_kib()?;
    let mut text = String::with_capacity(count.saturating_mul(32));
    let mut hosts = Vec::with_capacity(count);
    for i in 0..count {
        let host = format!("ad{i}.blocked.example");
        text.push_str("||");
        text.push_str(&host);
        text.push_str("^\n");
        hosts.push(host);
    }

    let list = RuleList::new(1, text.into_bytes().into_boxed_slice());
    let engine = DnsEngine::new([list]).map_err(std::io::Error::other)?;
    let indexed = rss_kib()?;
    let cold_ns = run_bench(&engine, &hosts, 1, true)?;
    let warmed = rss_kib()?;
    let hit_ns = run_bench(&engine, &hosts, 5, true)?;

    let misses: Vec<_> = (0..count)
        .map(|i| format!("ad{i}.allowed.example"))
        .collect();
    let miss_ns = run_bench(&engine, &misses, 5, false)?;

    println!(
        "rules={} baseline_kib={baseline} indexed_kib={indexed} warmed_kib={warmed} bytes_per_rule={:.2} cold_ns={cold_ns:.1} hit_ns={hit_ns:.1} miss_ns={miss_ns:.1}",
        engine.rules_count(),
        warmed.saturating_sub(baseline) as f64 * 1024.0 / count as f64,
    );

    Ok(())
}

fn rss_kib() -> Result<u64, Box<dyn Error>> {
    let rollup = fs::read_to_string("/proc/self/smaps_rollup")?;
    let rss = rollup
        .lines()
        .find(|line| line.starts_with("Rss:"))
        .ok_or("missing Rss in /proc/self/smaps_rollup")?;
    let kib = rss
        .split_whitespace()
        .nth(1)
        .ok_or("missing RSS value in /proc/self/smaps_rollup")?
        .parse::<u64>()?;

    Ok(kib)
}

fn run_bench(
    engine: &DnsEngine,
    hosts: &[String],
    rounds: usize,
    want: bool,
) -> Result<f64, Box<dyn Error>> {
    let mut result = DnsResult::default();
    let mut matched = 0;
    let start = Instant::now();
    for _ in 0..rounds {
        for host in hosts {
            let request = DnsRequest::new(host.as_bytes());
            engine.match_request_into(&request, &mut result);
            matched += usize::from(result.matched());
            result.reset();
        }
    }
    let total = hosts.len() * rounds;
    if total == 0 || (want && matched != total) || (!want && matched != 0) {
        return Err(format!("matched {matched} of {total}, wanted matches={want}").into());
    }

    Ok(start.elapsed().as_nanos() as f64 / total as f64)
}
