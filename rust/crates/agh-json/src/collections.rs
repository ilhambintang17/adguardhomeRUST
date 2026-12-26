//! Containers of `internal/aghalg`.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt::Display;

use agh_base::quote::join_slice;

use crate::nilable::GoSlice;

/// Returns the first slice that isn't nil.
pub fn coalesce_slice<T>(values: impl IntoIterator<Item = GoSlice<T>>) -> GoSlice<T> {
    values
        .into_iter()
        .find(|v| !v.is_nil())
        .unwrap_or(GoSlice::NIL)
}

/// Finds values that were added more than once.
#[derive(Clone, Debug)]
pub struct UniqChecker<T>(BTreeMap<T, usize>);

impl<T> Default for UniqChecker<T> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}

impl<T: Ord> UniqChecker<T> {
    /// Adds the values.
    pub fn add(&mut self, elems: impl IntoIterator<Item = T>) {
        for e in elems {
            *self.0.entry(e).or_default() += 1;
        }
    }

    /// Returns a checker with the values of both.
    #[must_use]
    pub fn merge(mut self, other: Self) -> Self {
        for (e, n) in other.0 {
            *self.0.entry(e).or_default() += n;
        }

        self
    }

    /// Returns an error with all values that aren't unique.
    pub fn validate(&self) -> Result<(), agh_base::Error>
    where
        T: Display,
    {
        let mut dup = self.0.iter().filter(|&(_, &n)| n > 1).peekable();
        if dup.peek().is_none() {
            return Ok(());
        }

        Err(agh_base::Error::msg(format!(
            "duplicated values: {}",
            join_slice(dup.map(|(e, _)| e))
        )))
    }
}

/// A map that is sorted by its own comparison function.
///
/// The function must return [`Ordering::Equal`] only for equal keys.
#[derive(Clone, Debug)]
pub struct SortedMap<K, V> {
    items: Vec<(K, V)>,
    cmp: fn(&K, &K) -> Ordering,
}

impl<K: Ord, V> Default for SortedMap<K, V> {
    fn default() -> Self {
        Self::new(K::cmp)
    }
}

impl<K, V> SortedMap<K, V> {
    /// Returns an empty map that is sorted by `cmp`.
    pub fn new(cmp: fn(&K, &K) -> Ordering) -> Self {
        Self {
            items: Vec::new(),
            cmp,
        }
    }

    fn find(&self, key: &K) -> Result<usize, usize> {
        self.items.binary_search_by(|(k, _)| (self.cmp)(k, key))
    }

    /// Sets the value of `key`.
    pub fn insert(&mut self, key: K, val: V) {
        match self.find(&key) {
            Ok(i) => self.items[i] = (key, val),
            Err(i) => self.items.insert(i, (key, val)),
        }
    }

    /// Returns the value of `key`.
    pub fn get(&self, key: &K) -> Option<&V> {
        self.find(key).ok().map(|i| &self.items[i].1)
    }

    /// Removes the value of `key` and returns it.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.find(key).ok().map(|i| self.items.remove(i).1)
    }

    /// Removes all values.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Goes over the values in the order of the keys.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.items.iter().map(|(k, v)| (k, v))
    }
}
