//! A small least-recently-used map for the rDNS and WHOIS caches.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

/// Keeps at most `capacity` values; reading one makes it the newest.
pub(crate) struct Lru<K, V> {
    capacity: usize,
    tick: u64,
    values: HashMap<K, (u64, V)>,
    ages: BTreeMap<u64, K>,
}

impl<K: Clone + Eq + Hash, V: Clone> Lru<K, V> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            tick: 0,
            values: HashMap::new(),
            ages: BTreeMap::new(),
        }
    }

    pub(crate) fn get(&mut self, key: &K) -> Option<V> {
        let (age, value) = self.values.get_mut(key)?;
        self.tick += 1;
        self.ages.remove(age);
        *age = self.tick;
        self.ages.insert(self.tick, key.clone());

        Some(value.clone())
    }

    pub(crate) fn insert(&mut self, key: K, value: V) {
        self.tick += 1;
        if let Some((age, _)) = self.values.insert(key.clone(), (self.tick, value)) {
            self.ages.remove(&age);
        }
        self.ages.insert(self.tick, key);
        while self.values.len() > self.capacity {
            let Some((_, oldest)) = self.ages.pop_first() else {
                break;
            };
            self.values.remove(&oldest);
        }
    }
}
