//! `internal/rdns`: cached reverse DNS lookups.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use agh_base::{Error, netip::Addr};

use crate::address_processor::RdnsProcessor;
use crate::lru::Lru;

/// Go's cache size for client addresses.
pub const DEFAULT_CACHE_SIZE: usize = 10_000;
/// Go's lifetime of a cached name.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(60 * 60);

/// The resolver of client addresses.
pub trait Exchanger: Send + Sync + 'static {
    /// Returns the host name, its TTL, and the error.  The name is cached even
    /// when there is an error.
    fn exchange(&self, ip: &Addr) -> (String, Duration, Option<Error>);
}

/// `rdns.Default`.
pub struct Rdns {
    exchanger: Arc<dyn Exchanger>,
    cache: Mutex<Lru<Addr, (Instant, String)>>,
    ttl: Duration,
}

impl Rdns {
    /// Creates a processor with a cache of `cache_size` names.
    pub fn new(exchanger: Arc<dyn Exchanger>, cache_size: usize, cache_ttl: Duration) -> Self {
        Self {
            exchanger,
            cache: Mutex::new(Lru::new(cache_size)),
            ttl: cache_ttl,
        }
    }

    /// Returns the name of `ip` at the time `now` and whether it changed.
    pub fn process_at(&self, ip: &Addr, now: Instant) -> (String, bool) {
        let cached = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(ip);
        if let Some((expiry, host)) = &cached
            && now <= *expiry
        {
            return (host.clone(), false);
        }

        let (host, ttl, _) = self.exchanger.exchange(ip);
        let expiry = now.checked_add(ttl.max(self.ttl)).unwrap_or(now);
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(ip.clone(), (expiry, host.clone()));

        let changed = cached.is_none_or(|(_, old)| old.is_empty() || old != host);

        (host, changed)
    }
}

impl RdnsProcessor for Rdns {
    fn process(&self, ip: &Addr) -> (String, bool) {
        self.process_at(ip, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use agh_base::{Error, netip::Addr};

    use super::{Exchanger, Rdns};

    #[derive(Default)]
    struct Fake(AtomicUsize);

    impl Exchanger for Fake {
        fn exchange(&self, _ip: &Addr) -> (String, Duration, Option<Error>) {
            let name =
                ["a.example", "a.example", "b.example"][self.0.fetch_add(1, Ordering::SeqCst)];

            (name.to_owned(), Duration::from_secs(20), None)
        }
    }

    #[test]
    fn names_are_cached_and_changes_reported() -> Result<(), Error> {
        let rdns = Rdns::new(Arc::new(Fake::default()), 2, Duration::from_secs(10));
        let ip = Addr::parse("192.0.2.1")?;
        let start = Instant::now();
        let at = |secs| rdns.process_at(&ip, start + Duration::from_secs(secs));

        assert_eq!(at(0), ("a.example".to_owned(), true));
        // The TTL of the answer is longer than the configured one.
        assert_eq!(at(20), ("a.example".to_owned(), false));
        assert_eq!(at(21), ("a.example".to_owned(), false));
        assert_eq!(at(42), ("b.example".to_owned(), true));

        Ok(())
    }
}
