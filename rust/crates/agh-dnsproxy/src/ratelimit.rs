//! Sliding-window limits for UDP clients, grouped by subnet.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use agh_base::netip::{Addr, Prefix};

const WINDOW: Duration = Duration::from_secs(1);
const BUCKET_LIFETIME: Duration = Duration::from_secs(3600);

pub struct RateLimitConfig {
    pub requests_per_second: usize,
    pub ipv4_prefix: u8,
    pub ipv6_prefix: u8,
    pub allow: Vec<Prefix>,
}

pub(crate) struct RateLimit {
    config: RateLimitConfig,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    buckets: HashMap<Addr, Bucket>,
    last_clean: Option<Instant>,
}

struct Bucket {
    opened: Instant,
    recent: VecDeque<Instant>,
}

impl RateLimit {
    pub(crate) fn new(config: RateLimitConfig) -> Result<Self, crate::Error> {
        if config.ipv4_prefix > 32 || config.ipv6_prefix > 128 {
            return Err(crate::Error::new("invalid rate limit prefix length"));
        }
        Ok(Self {
            config,
            state: Mutex::default(),
        })
    }

    pub(crate) fn allowed(&self, ip: IpAddr) -> bool {
        let addr = Addr::from(ip).unmap();
        if self.config.requests_per_second == 0
            || self
                .config
                .allow
                .iter()
                .any(|prefix| prefix.contains(addr.clone()))
        {
            return true;
        }
        let bits = if addr.is_4() {
            self.config.ipv4_prefix
        } else {
            self.config.ipv6_prefix
        };
        let network = Prefix::from_addr(addr, i32::from(bits)).masked().addr();
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state
            .last_clean
            .is_none_or(|last| now.duration_since(last) >= BUCKET_LIFETIME)
        {
            state
                .buckets
                .retain(|_, bucket| now.duration_since(bucket.opened) < BUCKET_LIFETIME);
            state.last_clean = Some(now);
        }
        let bucket = state.buckets.entry(network).or_insert_with(|| Bucket {
            opened: now,
            recent: VecDeque::new(),
        });
        if now.duration_since(bucket.opened) >= BUCKET_LIFETIME {
            bucket.opened = now;
            bucket.recent.clear();
        }
        if bucket.recent.len() >= self.config.requests_per_second {
            if bucket
                .recent
                .front()
                .is_some_and(|oldest| now.duration_since(*oldest) < WINDOW)
            {
                return false;
            }
            bucket.recent.pop_front();
        }
        bucket.recent.push_back(now);
        true
    }
}
