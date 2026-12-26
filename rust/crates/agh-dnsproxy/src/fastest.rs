//! Fastest-address selection from all successful upstream replies.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use agh_dnsmsg::{Msg, RData, Record};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::Upstream;

const CACHE_CAPACITY: usize = 64 * 1024;
const CACHED_FOR: Duration = Duration::from_secs(600);
const TCP_DEADLINE: Duration = Duration::from_secs(4);

#[derive(Default)]
pub(crate) struct Fastest {
    recent: Arc<Mutex<Recent>>,
}

#[derive(Default)]
struct Recent {
    entries: HashMap<IpAddr, Probe>,
    bytes: usize,
}

struct Probe {
    elapsed: Option<Duration>,
    expires: Instant,
    used: Instant,
}

impl Fastest {
    pub(crate) async fn select(
        &self,
        replies: &[(Msg, Arc<dyn Upstream>)],
        deadline: Duration,
        ports: [u16; 2],
    ) -> Option<IpAddr> {
        let addresses: HashSet<_> = replies
            .iter()
            .flat_map(|(msg, _)| &msg.answer)
            .filter_map(record_ip)
            .filter(|ip| !ip.is_unspecified())
            .collect();
        if addresses.len() <= 1 {
            return addresses.into_iter().next();
        }

        let mut tasks = JoinSet::new();
        let mut best = None::<(IpAddr, Duration)>;
        let now = Instant::now();
        {
            let mut cache = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
            for address in addresses {
                if let Some(probe) = cache
                    .entries
                    .get_mut(&address)
                    .filter(|probe| probe.expires > now)
                {
                    probe.used = now;
                    if let Some(elapsed) = probe.elapsed
                        && best.is_none_or(|(_, best_time)| elapsed < best_time)
                    {
                        best = Some((address, elapsed));
                    }
                    continue;
                }
                for port in ports {
                    let cache = self.recent.clone();
                    tasks.spawn(async move {
                        let start = Instant::now();
                        let elapsed = timeout(TCP_DEADLINE, TcpStream::connect((address, port)))
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .map(|_| Duration::from_millis(start.elapsed().as_millis() as u64));
                        cache
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .add(address, elapsed);
                        elapsed.map(|elapsed| (address, elapsed))
                    });
                }
            }
        }
        let deadline = if deadline.is_zero() {
            Duration::from_secs(1)
        } else {
            deadline
        };
        let first = timeout(deadline, async {
            while let Some(ping) = tasks.join_next().await {
                if let Ok(Some(probe)) = ping {
                    return Some(probe);
                }
            }
            None
        })
        .await
        .ok()
        .flatten();
        if !tasks.is_empty() {
            // Finish scheduled probes for the next lookup, within TCP_DEADLINE.
            tokio::spawn(async move { while tasks.join_next().await.is_some() {} });
        }
        match (first, best) {
            (Some(first), Some(best)) => Some(if first.1 <= best.1 { first.0 } else { best.0 }),
            (one, other) => one.or(other).map(|probe| probe.0),
        }
    }
}

impl Recent {
    fn add(&mut self, ip: IpAddr, elapsed: Option<Duration>) {
        let address = ip.to_canonical();
        let now = Instant::now();
        if self.entries.get(&address).is_some_and(|probe| {
            probe.expires > now
                && match (elapsed, probe.elapsed) {
                    (None, _) => true,
                    (Some(next), Some(prev)) => prev <= next,
                    (Some(_), None) => false,
                }
        }) {
            return;
        }
        if !self.entries.contains_key(&address) {
            let cost = probe_cost(address);
            while self.bytes + cost > CACHE_CAPACITY {
                let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, probe)| probe.used)
                    .map(|(&ip, _)| ip)
                else {
                    return;
                };
                self.entries.remove(&oldest);
                self.bytes -= probe_cost(oldest);
            }
            self.bytes += cost;
        }
        self.entries.insert(
            address,
            Probe {
                elapsed,
                expires: now + CACHED_FOR,
                used: now,
            },
        );
    }
}

fn probe_cost(address: IpAddr) -> usize {
    if address.is_ipv4() { 11 } else { 23 }
}

pub(crate) fn record_ip(record: &Record) -> Option<IpAddr> {
    match record.data {
        RData::A(Some(ip)) => Some(ip.into()),
        RData::Aaaa(Some(ip)) => Some(ip.into()),
        _ => None,
    }
}
