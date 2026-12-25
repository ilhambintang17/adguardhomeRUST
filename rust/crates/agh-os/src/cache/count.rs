//! The generic cache that is limited by the number of entries.

use std::borrow::Borrow;
use std::hash::{BuildHasher, Hash, RandomState};
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use super::slab::Slab;

struct Entry<K, V> {
    key: K,
    value: V,

    /// The time after which the entry is ignored, if any.
    expires: Option<Instant>,
}

impl<K, V> Entry<K, V> {
    fn is_expired(&self) -> bool {
        self.expires.is_some_and(|t| t < Instant::now())
    }
}

/// A cache that evicts the least recently used entry when it has too many.
pub struct LruCache<K, V> {
    entries: Mutex<Slab<Entry<K, V>>>,
    hasher: RandomState,
    max_count: usize,
}

impl<K: Hash + Eq, V: Clone> LruCache<K, V> {
    /// Creates an empty cache for at most `max_count` entries.
    pub fn new(max_count: NonZeroUsize) -> Self {
        Self {
            entries: Mutex::new(Slab::new()),
            hasher: RandomState::new(),
            max_count: max_count.get(),
        }
    }

    /// Returns the value and marks the entry as the most recently used one.  An
    /// expired entry is removed.
    pub fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.hash(key);
        let mut entries = self.entries.lock();
        let idx = entries.find(hash, |e| e.key.borrow() == key)?;
        if entries.get(idx)?.is_expired() {
            entries.remove(idx);

            return None;
        }

        entries.touch(idx);

        Some(entries.get(idx)?.value.clone())
    }

    /// Reports whether there is an entry that hasn't expired.  This doesn't
    /// count as a use of the entry.
    pub fn has<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.hash(key);
        let entries = self.entries.lock();

        entries
            .find(hash, |e| e.key.borrow() == key)
            .and_then(|idx| entries.get(idx))
            .is_some_and(|e| !e.is_expired())
    }

    /// Stores a value.  Replacing a value keeps the expiration time that the
    /// entry already has.
    pub fn set(&self, key: K, value: V) {
        self.store(key, value, None);
    }

    /// Stores a value that is ignored once `ttl` has passed.
    pub fn set_with_ttl(&self, key: K, value: V, ttl: Duration) {
        self.store(key, value, Instant::now().checked_add(ttl));
    }

    fn store(&self, key: K, value: V, expires: Option<Instant>) {
        let hash = self.hash(&key);
        let mut entries = self.entries.lock();

        if let Some(idx) = entries.find(hash, |e| e.key == key) {
            entries.touch(idx);
            if let Some(entry) = entries.get_mut(idx) {
                entry.value = value;
                entry.expires = expires.or(entry.expires);
            }

            return;
        }

        if entries.len() >= self.max_count {
            entries.pop_front();
        }

        entries.insert(
            hash,
            Entry {
                key,
                value,
                expires,
            },
        );
    }

    fn hash<Q: Hash + ?Sized>(&self, key: &Q) -> u32 {
        self.hasher.hash_one(key) as u32
    }
}
