//! Safe Browsing and parental control by hash prefixes,
//! `internal/filtering/hashprefix`.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agh_base::netutil;
use agh_dnsmsg::{Msg, RData, TYPE_TXT, new_id};
use agh_dnsproxy::Upstream;
use agh_os::cache::{ByteCache, ByteCacheConfig};
use sha2::{Digest, Sha256};

use crate::suffix::public_suffix;

/// The length of a hash prefix in bytes.
const PREFIX_LEN: usize = 2;
/// The length of a hash.
const HASH_SIZE: usize = 32;
const EXPIRY_SIZE: usize = 8;

type Hash = [u8; HASH_SIZE];
type Prefix = [u8; PREFIX_LEN];

/// The future of a [`Checker`].
pub type CheckFuture<'a> = Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;

/// A safe browsing or parental control checker, `filtering.Checker`.
pub trait Checker: Send + Sync {
    /// Whether requests for `host` must be blocked.
    fn check<'a>(&'a self, host: &'a str) -> CheckFuture<'a>;
}

/// The configuration of a [`HashPrefixChecker`].
pub struct Config {
    /// The server that gets the TXT questions.
    pub upstream: Arc<dyn Upstream>,
    /// The fully qualified suffix of the questions.
    pub txt_suffix: String,
    pub cache_time: Duration,
    /// The maximum size of the cache in bytes, or zero for no limit.
    pub cache_size: u64,
}

/// `hashprefix.Checker`.
pub struct HashPrefixChecker {
    upstream: Arc<dyn Upstream>,
    cache: ByteCache,
    txt_suffix: String,
    cache_time: Duration,
}

struct CacheItem {
    /// Seconds since the Unix epoch.
    expiry: u64,
    hashes: Vec<Hash>,
}

impl CacheItem {
    fn decode(data: &[u8]) -> Self {
        let mut expiry = [0; EXPIRY_SIZE];
        let head = data.get(..EXPIRY_SIZE).unwrap_or(data);
        expiry[..head.len()].copy_from_slice(head);
        let hashes = data
            .get(EXPIRY_SIZE..)
            .unwrap_or_default()
            .as_chunks::<HASH_SIZE>()
            .0
            .to_vec();

        Self {
            expiry: u64::from_be_bytes(expiry),
            hashes,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(EXPIRY_SIZE + self.hashes.len() * HASH_SIZE);
        data.extend_from_slice(&self.expiry.to_be_bytes());
        data.extend_from_slice(self.hashes.as_flattened());

        data
    }
}

enum Cached {
    Found(bool),
    Request(Vec<Hash>),
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn prefix(hash: &Hash) -> Prefix {
    [hash[0], hash[1]]
}

/// The hashes of the host and of the domains above it, up to four labels and
/// not including an ICANN public suffix.
fn hostname_to_hashes(host: &str) -> Vec<Hash> {
    /// How many labels are hashed.
    const SUBDOMAIN_NUM: usize = 4;

    let (suffix, icann) = public_suffix(host.as_bytes());
    let suffix = if icann { suffix } else { b"" };

    let host = host
        .rmatch_indices('.')
        .nth(SUBDOMAIN_NUM - 1)
        .map_or(host, |(i, _)| &host[i + 1..]);

    netutil::subdomains(host)
        .take_while(|s| s.as_bytes() != suffix)
        .map(|s| Sha256::digest(s.as_bytes()).into())
        .collect()
}

impl HashPrefixChecker {
    pub fn new(conf: Config) -> Self {
        Self {
            upstream: conf.upstream,
            cache: ByteCache::new(&ByteCacheConfig {
                max_size: conf.cache_size,
                ..ByteCacheConfig::default()
            }),
            txt_suffix: conf.txt_suffix,
            cache_time: conf.cache_time,
        }
    }

    /// The name of the TXT question for the hashes.
    fn question(&self, hashes: &[Hash]) -> String {
        let mut q = String::new();
        for hash in hashes {
            for b in prefix(hash) {
                q.push_str(&format!("{b:02x}"));
            }
            q.push('.');
        }
        q.push_str(&self.txt_suffix);

        q
    }

    fn find_in_cache(&self, mut hashes: Vec<Hash>) -> Cached {
        let now = unix_now();

        let mut i = 0;
        for j in 0..hashes.len() {
            let hash = hashes[j];
            let item = self
                .cache
                .get(&prefix(&hash))
                .map(|data| CacheItem::decode(&data));
            match item {
                Some(item) if now <= item.expiry => {
                    // Go compares against the slice that it compacts in place.
                    if hashes.iter().any(|h| item.hashes.contains(h)) {
                        return Cached::Found(true);
                    }
                }
                _ => {
                    hashes[i] = hash;
                    i += 1;
                }
            }
        }

        if i == 0 {
            return Cached::Found(false);
        }
        hashes.truncate(i);

        Cached::Request(hashes)
    }

    fn set_cache(&self, pref: Prefix, hashes: Vec<Hash>) {
        let item = CacheItem {
            expiry: unix_now().saturating_add(self.cache_time.as_secs()),
            hashes,
        };
        self.cache.set(&pref, &item.encode());
    }

    fn store_in_cache(&self, requested: &[Hash], received: &[Hash]) {
        let mut by_prefix: HashMap<Prefix, Vec<Hash>> = HashMap::new();
        for hash in received {
            by_prefix.entry(prefix(hash)).or_default().push(*hash);
        }
        for (pref, hashes) in by_prefix {
            self.set_cache(pref, hashes);
        }

        for hash in requested {
            if self.cache.get(&prefix(hash)).is_none() {
                self.set_cache(prefix(hash), Vec::new());
            }
        }
    }

    async fn check_host(&self, host: &str) -> Result<bool, String> {
        let requested = match self.find_in_cache(hostname_to_hashes(host)) {
            Cached::Found(blocked) => return Ok(blocked),
            Cached::Request(hashes) => hashes,
        };

        let mut req = Msg {
            id: new_id(),
            ..Msg::default()
        };
        req.set_question(self.question(&requested).into_bytes(), TYPE_TXT);

        let resp = self
            .upstream
            .exchange(&req)
            .await
            .map_err(|err| format!("getting hashes: {err}"))?;

        let received = hashes_from_answer(&resp);
        let matched = requested.iter().any(|h| received.contains(h));
        self.store_in_cache(&requested, &received);

        Ok(matched)
    }
}

impl Checker for HashPrefixChecker {
    fn check<'a>(&'a self, host: &'a str) -> CheckFuture<'a> {
        Box::pin(self.check_host(host))
    }
}

/// The well-formed hex hashes of the TXT records of the answer.
fn hashes_from_answer(resp: &Msg) -> Vec<Hash> {
    resp.answer
        .iter()
        .filter(|r| r.rtype == TYPE_TXT)
        .filter_map(|r| match &r.data {
            RData::Txt(strings) => Some(strings),
            _ => None,
        })
        .flatten()
        .filter_map(|text| decode_hex(text))
        .collect()
}

fn decode_hex(text: &[u8]) -> Option<Hash> {
    let (pairs, rest) = text.as_chunks::<2>();
    if pairs.len() != HASH_SIZE || !rest.is_empty() {
        return None;
    }

    let mut hash = [0; HASH_SIZE];
    for (out, [hi, lo]) in hash.iter_mut().zip(pairs) {
        let digit = |b: u8| char::from(b).to_digit(16);
        *out = (digit(*hi)? * 16 + digit(*lo)?) as u8;
    }

    Some(hash)
}
