//! Writes the database that `rust/oracle/stats` reads with Go.

use std::path::PathBuf;
use std::time::Duration;

use agh_stats::{Config, Entry, IgnoreEngine, ResultCode, Stats};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("usage: write_fixture <database-path>")?;
    let stats = Stats::new(Config {
        filename: path,
        limit: Duration::from_secs(24 * 3600),
        enabled: true,
        ignored: IgnoreEngine::new(Vec::new(), false)?,
        ignored_nil: true,
        should_count_client: Box::new(|_| true),
        unit_id: Some(Box::new(|| 500_000)),
    })?;
    stats.update(&Entry {
        client: "192.0.2.88".to_owned(),
        domain: "rust-written.example".into(),
        upstream_stats: Vec::new(),
        result: ResultCode::Filtered,
        processing_time: Duration::from_micros(16_000),
    });
    stats.close()?;

    Ok(())
}
