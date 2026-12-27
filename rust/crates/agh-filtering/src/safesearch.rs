//! Safe Search rewrites, `internal/filtering/safesearch`.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agh_base::netip::Addr;
use agh_dnsmsg::{TYPE_A, TYPE_AAAA, TYPE_HTTPS};
use agh_urlfilter::{DnsEngine, DnsRequest, RewriteValue, RuleList};
use parking_lot::{Mutex, RwLock};

use crate::Reason;
use crate::result::{FilterResult, ResultRule, list_id};

/// The list ID of the rules, `rulelist.IDSafeSearch`.
const RULE_LIST_ID: u64 = u64::MAX - 4;

const BING: &str = include_str!("safesearch/bing.txt");
const DUCKDUCKGO: &str = include_str!("safesearch/duckduckgo.txt");
const ECOSIA: &str = include_str!("safesearch/ecosia.txt");
const GOOGLE: &str = include_str!("safesearch/google.txt");
const PIXABAY: &str = include_str!("safesearch/pixabay.txt");
const YANDEX: &str = include_str!("safesearch/yandex.txt");
const YOUTUBE: &str = include_str!("safesearch/youtube.txt");

/// The settings of Safe Search, `filtering.SafeSearchConfig`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SafeSearchConfig {
    pub enabled: bool,
    pub bing: bool,
    pub duckduckgo: bool,
    pub ecosia: bool,
    pub google: bool,
    pub pixabay: bool,
    pub yandex: bool,
    pub youtube: bool,
}

/// A service for search engine rewrites, `filtering.SafeSearch`.
pub trait SafeSearch: Send + Sync {
    /// The rewrite of `host`, or an empty result.
    fn check_host(&self, host: &str, qtype: u16) -> Result<FilterResult, agh_base::Error>;

    /// Changes the providers.  `enabled` doesn't turn the checks off; the
    /// settings of the request do that.
    fn update(&self, conf: &SafeSearchConfig) -> Result<(), agh_base::Error>;
}

/// The cached data of a rewrite.
#[derive(Clone)]
enum Cached {
    Ip(Addr),
    CanonName(String),
}

impl Cached {
    fn result(&self) -> FilterResult {
        let mut res = FilterResult {
            reason: Reason::FilteredSafeSearch,
            is_filtered: true,
            ..FilterResult::default()
        };
        match self {
            Self::Ip(ip) => res.rules.push(ResultRule {
                text: String::new(),
                ip: ip.clone(),
                filter_list_id: list_id::SAFE_SEARCH,
            }),
            Self::CanonName(name) => res.canon_name.clone_from(name),
        }

        res
    }
}

/// Entries by query type and host, limited by the total size of their data.
/// Go keeps the same data gob-encoded in a byte cache; the size of an entry
/// differs, but no result does.
#[derive(Default)]
struct Cache {
    entries: HashMap<(u16, String), (u64, Cached)>,
    size: u64,
}

impl Cache {
    fn entry_size(host: &str, value: &Cached) -> u64 {
        let value_len = match value {
            Cached::Ip(_) => 16,
            Cached::CanonName(name) => name.len(),
        };

        (host.len() + value_len + 8) as u64
    }

    fn remove(&mut self, key: &(u16, String)) {
        if let Some((_, value)) = self.entries.remove(key) {
            self.size -= Self::entry_size(&key.1, &value);
        }
    }

    fn set(&mut self, key: (u16, String), expiry: u64, value: Cached, max_size: u64) {
        let size = Self::entry_size(&key.1, &value);
        self.remove(&key);
        if max_size != 0 {
            if size > max_size {
                return;
            }
            while self.size + size > max_size {
                let Some(victim) = self.entries.keys().next().cloned() else {
                    break;
                };
                self.remove(&victim);
            }
        }
        self.size += size;
        self.entries.insert(key, (expiry, value));
    }
}

/// `safesearch.Default`.
pub struct DefaultSafeSearch {
    engine: RwLock<Option<DnsEngine>>,
    cache: Mutex<Cache>,
    cache_size: u64,
    cache_ttl: Duration,
}

impl DefaultSafeSearch {
    /// Makes the service.  `cache_size` is in bytes, zero for no limit.
    pub fn new(
        conf: &SafeSearchConfig,
        cache_size: u64,
        cache_ttl: Duration,
    ) -> Result<Self, agh_base::Error> {
        let ss = Self {
            engine: RwLock::new(None),
            cache: Mutex::default(),
            cache_size,
            cache_ttl,
        };
        ss.reset_engine(conf)?;

        Ok(ss)
    }

    /// Replaces the engine.  As in Go, a disabled configuration keeps the old
    /// one.
    fn reset_engine(&self, conf: &SafeSearchConfig) -> Result<(), agh_base::Error> {
        if !conf.enabled {
            return Ok(());
        }

        let mut text = Vec::new();
        for (on, rules) in [
            (conf.bing, BING),
            (conf.duckduckgo, DUCKDUCKGO),
            (conf.ecosia, ECOSIA),
            (conf.google, GOOGLE),
            (conf.pixabay, PIXABAY),
            (conf.yandex, YANDEX),
            (conf.youtube, YOUTUBE),
        ] {
            if on {
                text.extend_from_slice(rules.as_bytes());
            }
        }

        let engine = DnsEngine::new([RuleList::new(RULE_LIST_ID, text)])
            .map_err(|err| agh_base::Error::msg(format!("creating rule storage: {err}")))?;
        *self.engine.write() = Some(engine);

        Ok(())
    }

    /// The first rewrite rule of the host, as CNAME or address.
    fn search(&self, host: &str, qtype: u16) -> Result<Option<Cached>, agh_base::Error> {
        let engine = self.engine.read();
        let Some(engine) = engine.as_ref() else {
            return Ok(None);
        };

        let host = agh_base::lower::to_lower(host);
        let matched = engine.match_request(&DnsRequest {
            hostname: host.as_bytes(),
            rr_type: qtype,
            ..DnsRequest::default()
        });
        let rewrites = matched.dns_rewrites();
        let Some(rewrite) = rewrites.first().and_then(|r| r.rewrite()) else {
            return Ok(None);
        };

        if rewrite.rr_type == qtype {
            return match &rewrite.value {
                RewriteValue::Address(ip) => Ok(Some(Cached::Ip(ip.clone()))),
                value => Err(agh_base::Error::msg(format!(
                    "expected ip rewrite value, got {value:?}"
                ))),
            };
        }

        Ok(Some(Cached::CanonName(
            rewrite.new_cname.to_str_lossy().into_owned(),
        )))
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl SafeSearch for DefaultSafeSearch {
    fn check_host(&self, host: &str, qtype: u16) -> Result<FilterResult, agh_base::Error> {
        if !matches!(qtype, TYPE_A | TYPE_AAAA | TYPE_HTTPS) {
            return Ok(FilterResult::default());
        }

        let key = (qtype, host.to_owned());
        {
            let mut cache = self.cache.lock();
            if let Some((expiry, value)) = cache.entries.get(&key) {
                if *expiry > unix_now() {
                    return Ok(value.result());
                }
                cache.remove(&key);
            }
        }

        let Some(value) = self.search(host, qtype)? else {
            return Ok(FilterResult::default());
        };
        let res = value.result();
        let expiry = unix_now().saturating_add(self.cache_ttl.as_secs());
        self.cache.lock().set(key, expiry, value, self.cache_size);

        Ok(res)
    }

    fn update(&self, conf: &SafeSearchConfig) -> Result<(), agh_base::Error> {
        self.reset_engine(conf)?;
        *self.cache.lock() = Cache::default();

        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn yandex_result_is_cached() {
        let conf = SafeSearchConfig {
            enabled: true,
            yandex: true,
            ..SafeSearchConfig::default()
        };
        let search = DefaultSafeSearch::new(&conf, 5000, Duration::from_secs(1800)).unwrap();
        let _ = search.check_host("yandex.ru", TYPE_A).unwrap();

        assert!(
            search
                .cache
                .lock()
                .entries
                .contains_key(&(TYPE_A, "yandex.ru".to_owned()))
        );
    }
}
