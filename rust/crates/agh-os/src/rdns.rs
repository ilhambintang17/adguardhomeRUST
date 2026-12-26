//! Names of clients from reverse DNS queries.

use std::future::Future;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use agh_base::Error;
use agh_base::netip::Addr;

use crate::cache::LruCache;
use crate::log::{self, KEY_ERROR, Logger};

/// Resolves addresses to names.
pub trait Exchanger: Send + Sync {
    /// Asks the local or an external server for the name of `ip`.  Returns the
    /// name, which is empty if there is none, and how long it is valid.  Both
    /// are used even if there is also an error.
    fn exchange(&self, ip: Addr) -> impl Future<Output = (String, Duration, Option<Error>)> + Send;
}

/// The settings of an [`Rdns`].
pub struct Config<E> {
    /// Gets messages about failures.
    pub logger: Logger,

    /// Resolves addresses that aren't in the cache.
    pub exchanger: E,

    /// The number of addresses to remember.
    pub cache_size: NonZeroUsize,

    /// The shortest time to remember a name.
    pub cache_ttl: Duration,
}

#[derive(Clone)]
struct CacheItem {
    host: String,

    /// The time after which the address is resolved again.  `None` means never.
    expiry: Option<Instant>,
}

/// Resolves addresses and remembers the results.  An address without a name is
/// remembered too, so that it isn't resolved again and again.
pub struct Rdns<E> {
    conf: Config<E>,
    cache: LruCache<Addr, CacheItem>,
}

impl<E: Exchanger> Rdns<E> {
    /// Creates a resolver with an empty cache.
    pub fn new(conf: Config<E>) -> Self {
        Self {
            cache: LruCache::new(conf.cache_size),
            conf,
        }
    }

    /// Returns the name of `ip`, and whether it is new or has changed since the
    /// last call.
    ///
    /// The second value is also true if there was no name and there still is
    /// none.
    pub async fn process(&self, ip: Addr) -> (String, bool) {
        let old = self.cache.get(&ip);
        if let Some(item) = &old
            && item.expiry.is_none_or(|t| Instant::now() <= t)
        {
            return (item.host.clone(), false);
        }

        let old_host = old.map(|item| item.host).unwrap_or_default();
        let (host, ttl, err) = self.conf.exchanger.exchange(ip.clone()).await;
        if let Some(err) = err {
            log::debug!(self.conf.logger, "resolving", "ip" => %ip, KEY_ERROR => %err);
        }

        let item = CacheItem {
            host: host.clone(),
            expiry: Instant::now().checked_add(ttl.max(self.conf.cache_ttl)),
        };
        self.cache.set(ip, item);

        let is_changed = old_host.is_empty() || host != old_host;

        (host, is_changed)
    }
}
