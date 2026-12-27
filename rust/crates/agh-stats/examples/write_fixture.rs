use std::path::PathBuf;

use agh_stats::{ResultCode, Stats, StatsConfig, StatsEntry};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("usage: write_fixture <database-path>")?;
    let mut stats = Stats::open(
        path,
        StatsConfig {
            enabled: true,
            limit_hours: 24,
            ignored_domains: Vec::new(),
            ignored_client_ids: Vec::new(),
        },
        500_000,
    )?;
    stats.update(StatsEntry {
        unit_id: 500_000,
        domain: "rust-written.example".to_owned(),
        client: "192.0.2.88".to_owned(),
        result: ResultCode::Filtered,
        processing_time_micros: 16_000,
        upstreams: Vec::new(),
    });
    stats.close()?;
    Ok(())
}
