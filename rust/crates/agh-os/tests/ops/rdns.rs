//! Reverse DNS cache.

use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agh_base::Error;
use agh_base::bytestring::lossy;
use agh_base::netip::Addr;
use agh_base::quote::quote;
use agh_os::log::{Format, Level};
use agh_os::rdns::{Config, Exchanger, Rdns};

use super::log::{new_logger, without_numbers};
use super::{int, ok, text};
use crate::common::{Args, Op, Outcome, Rng};

pub fn ops() -> Vec<Op> {
    vec![Op {
        name: "rdns",
        run,
        random: |rng| Some(random_args(rng)),
    }]
}

const IPS: &[&str] = &["1.2.3.4", "4.3.2.1", "192.0.2.1", "2001:db8::1", "0.0.0.0"];
const HOSTS: &[&str] = &["", "one.example", "two.example", "local.arpa"];
const ERRS: &[&str] = &["", "no such host", "timeout"];

fn random_args(rng: &mut Rng) -> Args {
    let cache_size = rng.pick(&["1", "2", "4"]);
    let cache_ttl = rng.pick(&["0", "3600000"]);
    let mut args = vec![cache_size.into(), cache_ttl.into()];

    for _ in 0..1 + rng.below(10) {
        let wait = if cache_ttl == "0" && rng.chance(3) {
            "1"
        } else {
            "0"
        };
        args.push(wait.into());
        args.push(rng.pick(IPS).into());
        args.push(rng.pick(HOSTS).into());
        args.push(rng.pick(&["0", "0", "3600000"]).into());
        args.push(rng.pick(ERRS).into());
    }

    args
}

#[derive(Default)]
struct MockState {
    host: Mutex<String>,
    ttl: Mutex<Duration>,
    err: Mutex<Option<String>>,
    hits: AtomicUsize,
}

#[derive(Clone)]
struct MockExchanger(Arc<MockState>);

impl Exchanger for MockExchanger {
    async fn exchange(&self, _ip: Addr) -> Result<(String, Duration), Error> {
        self.0.hits.fetch_add(1, Ordering::Relaxed);
        let host = self.0.host.lock().unwrap().clone();
        let ttl = *self.0.ttl.lock().unwrap();
        let err = self.0.err.lock().unwrap().clone();
        match err {
            Some(msg) => Err(Error::msg(msg)),
            None => Ok((host, ttl)),
        }
    }
}

fn run(a: &[Vec<u8>]) -> Outcome {
    let (logger, buf) = new_logger(Level::Debug, Format::AdGuard);
    let state = Arc::new(MockState::default());
    let r = Rdns::new(Config {
        logger,
        exchanger: MockExchanger(Arc::clone(&state)),
        cache_size: NonZeroUsize::new(int(&a[0]) as usize).unwrap(),
        cache_ttl: Duration::from_millis(int(&a[1]) as u64),
    });

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut out = String::new();
    for step in a[2..].chunks_exact(5) {
        if step[0] == b"1" {
            let start = Instant::now();
            while Instant::now() <= start {}
        }

        let ip = Addr::parse(&step[1]).unwrap();
        *state.host.lock().unwrap() = lossy(&step[2]).into_owned();
        *state.ttl.lock().unwrap() = Duration::from_millis(int(&step[3]) as u64);
        *state.err.lock().unwrap() = (!step[4].is_empty()).then(|| text(&step[4]).to_owned());
        state.hits.store(0, Ordering::Relaxed);

        let (host, changed) = rt.block_on(r.process(ip));
        let hits = state.hits.load(Ordering::Relaxed);
        writeln!(out, "{hits} {} {changed}", quote(&host)).unwrap();
    }
    drop(r);

    ok(format!("{out}{}", without_numbers(&buf.text())))
}
