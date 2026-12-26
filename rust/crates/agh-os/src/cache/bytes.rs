//! The cache of byte strings that is limited by size.

use std::hash::{BuildHasher, RandomState};
use std::ops::Deref;
use std::sync::Arc;

use parking_lot::Mutex;

use super::slab::Slab;

/// The limits of a [`ByteCache`].  Zero means that there is no limit.
#[derive(Clone, Copy, Debug, Default)]
pub struct ByteCacheConfig {
    /// The maximum total size of the keys and values, in bytes.
    pub max_size: u64,

    /// The maximum size of one key with its value.  Larger entries are not
    /// stored.  Zero means `max_size`.
    pub max_element_size: u64,

    /// The maximum number of entries.
    pub max_count: u64,
}

/// The counters of a [`ByteCache`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Stats {
    /// The total size of the keys and values, in bytes.
    pub size: u64,

    /// The number of entries.
    pub count: u64,

    /// The number of lookups that found an entry.
    pub hit: u64,

    /// The number of lookups that did not.
    pub miss: u64,
}

/// A value from a [`ByteCache`].  Cloning it does not copy the data.
#[derive(Clone, Debug)]
pub struct CachedBytes {
    entry: Entry,
}

impl Deref for CachedBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.entry.split().1
    }
}

impl AsRef<[u8]> for CachedBytes {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

/// A key and its value in one allocation.
#[derive(Clone, Debug)]
struct Entry {
    data: Arc<[u8]>,
    key_len: usize,
}

impl Entry {
    fn new(key: &[u8], val: &[u8]) -> Self {
        let mut data: Arc<[u8]> = std::iter::repeat_n(0, key.len() + val.len()).collect();
        if let Some(data) = Arc::get_mut(&mut data) {
            let (key_dst, val_dst) = data.split_at_mut(key.len());
            key_dst.copy_from_slice(key);
            val_dst.copy_from_slice(val);
        }

        Self {
            data,
            key_len: key.len(),
        }
    }

    fn split(&self) -> (&[u8], &[u8]) {
        self.data.split_at(self.key_len)
    }

    fn size(&self) -> u64 {
        self.data.len() as u64
    }
}

struct State {
    entries: Slab<Entry>,
    size: u64,
    hit: u64,
    miss: u64,
}

impl State {
    const fn new() -> Self {
        Self {
            entries: Slab::new(),
            size: 0,
            hit: 0,
            miss: 0,
        }
    }
}

/// A cache of byte strings that evicts the least recently used entries when it
/// is full.  See the [module documentation](super) for its design.
pub struct ByteCache {
    state: Mutex<State>,
    hasher: RandomState,
    max_size: u64,
    max_element_size: u64,
    max_count: u64,
}

impl ByteCache {
    /// Creates an empty cache.
    ///
    /// # Panics
    ///
    /// Panics if the element limit is larger than the size limit.
    pub fn new(conf: &ByteCacheConfig) -> Self {
        let or = |v, default| if v == 0 { default } else { v };
        let max_size = or(conf.max_size, u64::MAX);
        let max_element_size = or(conf.max_element_size, max_size);
        assert!(
            max_element_size <= max_size,
            "cache: max_element_size {max_element_size} is greater than max_size {max_size}",
        );

        Self {
            state: Mutex::new(State::new()),
            hasher: RandomState::new(),
            max_size,
            max_element_size,
            max_count: or(conf.max_count, u64::MAX),
        }
    }

    /// Returns the value and marks the entry as the most recently used one.
    pub fn get(&self, key: &[u8]) -> Option<CachedBytes> {
        let hash = self.hash(key);
        let mut state = self.state.lock();

        let found = state.entries.find(hash, |e| e.split().0 == key);
        let Some(idx) = found else {
            state.miss += 1;

            return None;
        };

        state.hit += 1;
        state.entries.touch(idx);
        let entry = state.entries.get(idx)?.clone();

        Some(CachedBytes { entry })
    }

    /// Stores a value, evicting old entries if there is no room for it.  Does
    /// nothing if the entry is larger than the element limit.
    pub fn set(&self, key: &[u8], val: &[u8]) {
        let size = key.len() as u64 + val.len() as u64;
        if size > self.max_element_size {
            return;
        }

        let hash = self.hash(key);
        let entry = Entry::new(key, val);
        let mut guard = self.state.lock();
        let state = &mut *guard;

        // The old entry goes first, so that replacing it doesn't evict others.
        let replaced = state
            .entries
            .find(hash, |e| e.split().0 == key)
            .and_then(|idx| state.entries.remove(idx));
        state.size -= replaced.as_ref().map_or(0, Entry::size);

        while state.size > self.max_size - size || state.entries.len() as u64 >= self.max_count {
            let Some(evicted) = state.entries.pop_front() else {
                break;
            };

            state.size -= evicted.size();
        }

        state.entries.insert(hash, entry);
        state.size += size;
    }

    /// Removes the entry with the given key, if there is one.
    pub fn del(&self, key: &[u8]) {
        let hash = self.hash(key);
        let mut guard = self.state.lock();
        let state = &mut *guard;

        let removed = state
            .entries
            .find(hash, |e| e.split().0 == key)
            .and_then(|idx| state.entries.remove(idx));
        state.size -= removed.as_ref().map_or(0, Entry::size);
    }

    /// Removes all entries, frees their memory, and resets the counters.
    pub fn clear(&self) {
        let old = std::mem::replace(&mut *self.state.lock(), State::new());

        // Free the entries without holding the lock.
        drop(old);
    }

    /// Returns the current counters.
    pub fn stats(&self) -> Stats {
        let state = self.state.lock();

        Stats {
            size: state.size,
            count: state.entries.len() as u64,
            hit: state.hit,
            miss: state.miss,
        }
    }

    fn hash(&self, key: &[u8]) -> u32 {
        self.hasher.hash_one(key) as u32
    }
}
