//! Resident memory and lookup time of the filtering engines.  The arguments are
//! a data directory with the list in `filters/1.txt` and, optionally, the number
//! of rebuilds.  The Go counterpart is `rust/oracle/filtering/rss`.
#![expect(clippy::expect_used, clippy::unwrap_used, reason = "benchmark process")]

use std::sync::Arc;
use std::time::Instant;

use agh_filtering::http::{HttpClient, HttpFuture, HttpResponse};
use agh_filtering::{Config, DnsFilter, FilterYaml, Settings};

struct NoClient;

impl HttpClient for NoClient {
    fn get<'a>(&'a self, _: &'a str) -> HttpFuture<'a, HttpResponse> {
        Box::pin(async { Err(agh_base::Error::msg("no network")) })
    }
}

fn mib(key: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kib: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|l| l.split_ascii_whitespace().nth(1))
        .expect("field in /proc/self/status")
        .parse()
        .unwrap();

    kib / 1024
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let dir = std::env::args().nth(1).expect("data directory");
    let mut conf = Config::new(dir, Arc::new(NoClient));
    conf.filtering_enabled = true;
    conf.filters = vec![FilterYaml::new("http://lists.example/1", "x", 1, true)];
    let filter = Arc::new(DnsFilter::new(conf).unwrap());

    let rebuild = || {
        let f = Arc::clone(&filter);
        tokio::task::spawn_blocking(move || f.enable_filters(false))
    };
    rebuild().await.unwrap();
    let built = mib("VmRSS");
    let rebuilds = std::env::args().nth(2).map_or(3, |n| n.parse().unwrap());
    for _ in 0..rebuilds {
        rebuild().await.unwrap();
    }
    let (rebuilt, peak) = (mib("VmRSS"), mib("VmHWM"));

    let setts = Settings {
        filtering_enabled: true,
        protection_enabled: true,
        ..Settings::default()
    };
    let run = async |suffix: &str, want: bool| {
        const N: usize = 1_000_000;
        let names: Vec<_> = (0..N)
            .map(|i| format!("d{}.{suffix}", i * 7919 % N))
            .collect();
        let start = Instant::now();
        for name in &names {
            let res = filter.check_host(name, 1, &setts).await.unwrap();
            assert_eq!(res.is_filtered, want, "{name}");
        }

        start.elapsed().as_nanos() as f64 / N as f64
    };
    run("example.com", true).await;
    let hit = run("example.com", true).await;
    let miss = run("example.org", false).await;
    println!("built={built} rebuilt={rebuilt} peak={peak} hit_ns={hit:.0} miss_ns={miss:.0}");
}
