//! Generic container types, golibs `container`.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::{HashSet, VecDeque};
use std::fmt::{self, Display};
use std::hash::Hash;

use crate::quote::join_slice;

/// A key-value pair, `container.KeyValue`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyValue<K, V> {
    /// The key.
    pub key: K,
    /// The value.
    pub value: V,
}

/// A slice of [`KeyValue`]s, `container.KeyValues`.
pub type KeyValues<K, V> = Vec<KeyValue<K, V>>;

/// A set backed by a hash set, `container.MapSet`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MapSet<T: Hash + Eq>(HashSet<T>);

impl<T: Hash + Eq> MapSet<T> {
    /// Creates an empty set.
    pub fn new() -> Self {
        Self(HashSet::new())
    }

    /// Creates a set containing `values`, `container.NewMapSet`.
    pub fn from_values(values: impl IntoIterator<Item = T>) -> Self {
        Self(values.into_iter().collect())
    }

    /// Adds `v` to the set.
    pub fn add(&mut self, v: T) {
        self.0.insert(v);
    }

    /// Clears all elements while keeping capacity.
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// Removes `v` from the set.
    pub fn delete<Q: Hash + Eq + ?Sized>(&mut self, v: &Q)
    where
        T: Borrow<Q>,
    {
        self.0.remove(v);
    }

    /// Returns true if `v` is in the set.
    pub fn has<Q: Hash + Eq + ?Sized>(&self, v: &Q) -> bool
    where
        T: Borrow<Q>,
    {
        self.0.contains(v)
    }

    /// Returns the number of elements.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns true if the set is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates over elements while `f` returns true.
    pub fn range(&self, mut f: impl FnMut(&T) -> bool) {
        for v in &self.0 {
            if !f(v) {
                break;
            }
        }
    }

    /// Iterates over the elements.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.0.iter()
    }

    /// Returns all elements in an unspecified order.
    pub fn values(&self) -> Vec<T>
    where
        T: Clone,
    {
        self.0.iter().cloned().collect()
    }

    /// Keeps only elements also present in `other`.
    pub fn intersect_with(&mut self, other: &Self) {
        self.0.retain(|v| other.0.contains(v));
    }

    /// Returns a new set with elements present in both `self` and `other`.
    pub fn intersection(&self, other: &Self) -> Self
    where
        T: Clone,
    {
        Self(self.0.intersection(&other.0).cloned().collect())
    }

    /// Returns true if `self` and `other` share at least one element.
    pub fn intersects(&self, other: &Self) -> bool {
        let (small, big) = if self.len() <= other.len() {
            (self, other)
        } else {
            (other, self)
        };

        small.0.iter().any(|v| big.0.contains(v))
    }

    /// Formats the set deterministically sorted, `container.MapSetToString`.
    pub fn to_go_string(&self) -> String
    where
        T: Ord + Display,
    {
        let mut vals: Vec<&T> = self.0.iter().collect();
        vals.sort();

        join_slice(vals)
    }
}

impl<T: Hash + Eq> FromIterator<T> for MapSet<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self::from_values(iter)
    }
}

/// Formats an optional `MapSet` like `container.MapSetToString`, returning
/// `"nil"` for `None`.
pub fn map_set_to_string<T: Hash + Eq + Ord + Display>(set: Option<&MapSet<T>>) -> String {
    match set {
        Some(s) => s.to_go_string(),
        None => "nil".to_owned(),
    }
}

/// A set stored as a sorted deduplicated `Vec`, `container.SortedSliceSet`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SortedSliceSet<T> {
    elems: Vec<T>,
}

impl<T: Ord> SortedSliceSet<T> {
    /// Creates an empty set.
    pub const fn new() -> Self {
        Self { elems: Vec::new() }
    }

    /// Creates a set from `values`, sorting and deduplicating,
    /// `container.NewSortedSliceSet`.
    pub fn from_values(values: impl IntoIterator<Item = T>) -> Self {
        let mut elems: Vec<T> = values.into_iter().collect();
        elems.sort();
        elems.dedup();

        Self { elems }
    }

    /// Adds `v` to the set.
    pub fn add(&mut self, v: T) {
        if let Err(i) = self.elems.binary_search(&v) {
            self.elems.insert(i, v);
        }
    }

    /// Clears the set while keeping capacity.
    pub fn clear(&mut self) {
        self.elems.clear();
    }

    /// Removes `v` from the set.
    pub fn delete(&mut self, v: &T) {
        if let Ok(i) = self.elems.binary_search(v) {
            self.elems.remove(i);
        }
    }

    /// Returns true if `v` is in the set.
    pub fn has(&self, v: &T) -> bool {
        self.elems.binary_search(v).is_ok()
    }

    /// Returns the number of elements.
    pub fn len(&self) -> usize {
        self.elems.len()
    }

    /// Returns true if the set is empty.
    pub fn is_empty(&self) -> bool {
        self.elems.is_empty()
    }

    /// Calls `f` in sorted order while `f` returns true.
    pub fn range(&self, mut f: impl FnMut(&T) -> bool) {
        for v in &self.elems {
            if !f(v) {
                break;
            }
        }
    }

    /// Iterates over elements in sorted order.
    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.elems.iter()
    }

    /// Returns the underlying sorted slice.
    pub fn values(&self) -> &[T] {
        &self.elems
    }

    /// Returns true if `self` and `other` share at least one element.
    pub fn intersects(&self, other: &Self) -> bool {
        let (mut i, mut j) = (0, 0);
        while i < self.elems.len() && j < other.elems.len() {
            match self.elems[i].cmp(&other.elems[j]) {
                Ordering::Less => i += 1,
                Ordering::Greater => j += 1,
                Ordering::Equal => return true,
            }
        }

        false
    }
}

impl<T: Ord> FromIterator<T> for SortedSliceSet<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self::from_values(iter)
    }
}

impl<T: Display> Display for SortedSliceSet<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&join_slice(&self.elems))
    }
}

/// A fixed-capacity ring buffer, `container.RingBuffer`.
#[derive(Clone, Debug)]
pub struct RingBuffer<T> {
    buf: VecDeque<T>,
    cap: usize,
}

impl<T> RingBuffer<T> {
    /// Creates a ring buffer holding at most `size` elements,
    /// `container.NewRingBuffer`.
    pub fn new(size: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(size),
            cap: size,
        }
    }

    /// Pushes `e`, overwriting the oldest element when full.
    pub fn push(&mut self, e: T) {
        if self.cap == 0 {
            return;
        }
        if self.buf.len() == self.cap {
            self.buf.pop_front();
        }
        self.buf.push_back(e);
    }

    /// Clears all elements.
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Returns the number of elements currently stored.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns true if the buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Calls `f` from oldest to newest while `f` returns true.
    pub fn range(&self, mut f: impl FnMut(&T) -> bool) {
        for e in &self.buf {
            if !f(e) {
                break;
            }
        }
    }

    /// Calls `f` from newest to oldest while `f` returns true.
    pub fn reverse_range(&self, mut f: impl FnMut(&T) -> bool) {
        for e in self.buf.iter().rev() {
            if !f(e) {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // From golibs/container/mapset_example_test.go.
    #[test]
    fn mapset_like_go() {
        let mut set = MapSet::new();
        assert!(!set.has(&1));
        assert_eq!(set.to_go_string(), "[]");
        assert_eq!(map_set_to_string::<i32>(None), "nil");

        set.add(1);
        assert!(set.has(&1));
        assert_eq!(set.to_go_string(), "[1]");
        assert_eq!(set, MapSet::from_values([1]));

        set.add(2);
        let mut vals = set.values();
        vals.sort();
        assert_eq!(vals, [1, 2]);

        set.delete(&1);
        assert!(!set.has(&1));
        let mut count = 0;
        set.range(|_| {
            count += 1;
            false
        });
        assert_eq!(count, 1);

        let a = MapSet::from_values([1, 6, 10]);
        let b = MapSet::from_values([3, 6, 12]);
        assert!(a.intersects(&b));
        assert!(!a.intersects(&MapSet::from_values([2])));
        assert_eq!(a.intersection(&b).to_go_string(), "[6]");

        let mut a2 = a.clone();
        a2.intersect_with(&b);
        assert_eq!(a2.to_go_string(), "[6]");

        a2.clear();
        assert_eq!(a2.len(), 0);
    }

    // From golibs/container/sortedsliceset_test.go & example_test.go.
    #[test]
    fn sorted_slice_set_like_go() {
        let mut set = SortedSliceSet::from_values([1, 1, 1]);
        assert_eq!(set.values(), &[1]);
        assert_eq!(set.to_string(), "[1]");

        set.add(2);
        assert_eq!(set.values(), &[1, 2]);

        set.delete(&2);
        assert_eq!(set.values(), &[1]);

        let a = SortedSliceSet::from_values([1, 6, 10]);
        let b = SortedSliceSet::from_values([3, 6, 12]);
        assert!(a.intersects(&b));
        assert!(!a.intersects(&SortedSliceSet::from_values([2])));

        set.clear();
        assert_eq!(set.values(), &[] as &[i32]);
        assert_eq!(set.to_string(), "[]");
    }

    // From golibs/container/ringbuffer_test.go.
    #[test]
    fn ring_buffer_like_go() {
        let collect = |b: &RingBuffer<i32>, n: usize, rev: bool| -> Vec<i32> {
            let mut out = Vec::new();
            let mut f = |&e: &i32| {
                if out.len() >= n {
                    return false;
                }
                out.push(e);
                true
            };
            if rev {
                b.reverse_range(&mut f);
            } else {
                b.range(&mut f);
            }
            out
        };

        let mut b = RingBuffer::new(5);
        for i in 0..10 {
            b.push(i);
        }
        assert_eq!(collect(&b, b.len(), false), [5, 6, 7, 8, 9]);
        assert_eq!(collect(&b, b.len(), true), [9, 8, 7, 6, 5]);
        assert_eq!(collect(&b, b.len() - 1, false), [5, 6, 7, 8]);
        assert_eq!(collect(&b, b.len() / 2, true), [9, 8]);
        b.clear();
        assert_eq!(b.len(), 0);

        // TestRingBuffer_Range: the buffer is reused between the cases.
        let mut r = RingBuffer::new(5);
        for (count, want) in [
            (3, &[0, 1, 2][..]),
            (10, &[5, 6, 7, 8, 9]),
            (100, &[95, 96, 97, 98, 99]),
        ] {
            for i in 0..count {
                r.push(i);
            }
            assert_eq!(r.len(), want.len());
            assert_eq!(collect(&r, r.len(), false), want);
            let back: Vec<_> = want.iter().rev().copied().collect();
            assert_eq!(collect(&r, r.len(), true), back);
        }

        // TestRingBuffer_Range_increment.
        let mut inc = RingBuffer::new(5);
        for i in 0..10_i32 {
            inc.push(i);
            let want: Vec<_> = ((i - 4).max(0)..=i).collect();
            assert_eq!(collect(&inc, inc.len(), false), want);
            let back: Vec<_> = want.iter().rev().copied().collect();
            assert_eq!(collect(&inc, inc.len(), true), back);
        }

        let mut z = RingBuffer::new(0);
        for i in 0..10 {
            z.push(i);
            assert_eq!(z.len(), 0);
            assert!(collect(&z, 0, false).is_empty());
        }

        let mut one = RingBuffer::new(1);
        for i in 0..10 {
            one.push(i);
            assert_eq!(one.len(), 1);
            assert_eq!(collect(&one, 1, false), [i]);
            assert_eq!(collect(&one, 1, true), [i]);
        }
    }
}
