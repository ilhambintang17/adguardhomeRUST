//! The hash table and usage list that both caches share.

/// The index that means "no node".
const NIL: u32 = u32::MAX;

/// The number of buckets of a table that has just got its first item.
const MIN_BUCKETS: usize = 8;

/// A node of the slab.
struct Node<T> {
    /// The hash of the key.
    hash: u32,

    /// The next node in the hash bucket, or in the list of free nodes.
    chain: u32,

    /// The neighbor that was used less recently.
    prev: u32,

    /// The neighbor that was used more recently.
    next: u32,

    /// The stored item, or `None` if the node is free.
    item: Option<T>,
}

/// A hash table whose items are also ordered by their last use.
pub(super) struct Slab<T> {
    nodes: Vec<Node<T>>,

    /// The first nodes of the hash buckets.  The length is zero or a power of
    /// two.
    buckets: Vec<u32>,

    /// The first free node.
    free: u32,

    /// The least recently used node.
    front: u32,

    /// The most recently used node.
    back: u32,

    len: usize,
}

impl<T> Slab<T> {
    pub(super) const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            buckets: Vec::new(),
            free: NIL,
            front: NIL,
            back: NIL,
            len: 0,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    /// Returns the index of the item with the given hash for which `is_match`
    /// returns true.
    pub(super) fn find(&self, hash: u32, mut is_match: impl FnMut(&T) -> bool) -> Option<u32> {
        let mut idx = *self.buckets.get(self.bucket(hash))?;
        while idx != NIL {
            let node = &self.nodes[idx as usize];
            if node.hash == hash && node.item.as_ref().is_some_and(&mut is_match) {
                return Some(idx);
            }

            idx = node.chain;
        }

        None
    }

    pub(super) fn get(&self, idx: u32) -> Option<&T> {
        self.nodes[idx as usize].item.as_ref()
    }

    pub(super) fn get_mut(&mut self, idx: u32) -> Option<&mut T> {
        self.nodes[idx as usize].item.as_mut()
    }

    /// Marks an item as the most recently used one.
    pub(super) fn touch(&mut self, idx: u32) {
        if self.back != idx {
            self.unlink(idx);
            self.link_back(idx);
        }
    }

    /// Adds an item as the most recently used one.  The caller must make sure
    /// that there is no item with the same key.
    pub(super) fn insert(&mut self, hash: u32, item: T) {
        if self.len >= self.buckets.len() {
            self.grow();
        }

        let bucket = self.bucket(hash);
        let node = Node {
            hash,
            chain: self.buckets[bucket],
            prev: NIL,
            next: NIL,
            item: Some(item),
        };

        let idx = self.free;
        let idx = if idx == NIL {
            assert!(self.nodes.len() < NIL as usize, "cache: too many entries");
            self.nodes.push(node);

            (self.nodes.len() - 1) as u32
        } else {
            self.free = self.nodes[idx as usize].chain;
            self.nodes[idx as usize] = node;

            idx
        };

        self.buckets[bucket] = idx;
        self.link_back(idx);
        self.len += 1;
    }

    /// Removes the least recently used item.
    pub(super) fn pop_front(&mut self) -> Option<T> {
        match self.front {
            NIL => None,
            idx => self.remove(idx),
        }
    }

    /// Removes an item.
    pub(super) fn remove(&mut self, idx: u32) -> Option<T> {
        self.unlink(idx);
        self.unchain(idx);

        let node = &mut self.nodes[idx as usize];
        node.chain = self.free;
        self.free = idx;
        self.len -= 1;

        node.item.take()
    }

    fn bucket(&self, hash: u32) -> usize {
        hash as usize & self.buckets.len().wrapping_sub(1)
    }

    /// Doubles the number of buckets.
    fn grow(&mut self) {
        let buckets = (self.buckets.len() * 2).max(MIN_BUCKETS);
        self.buckets.clear();
        self.buckets.resize(buckets, NIL);

        for idx in 0..self.nodes.len() {
            if self.nodes[idx].item.is_none() {
                continue;
            }

            let bucket = self.bucket(self.nodes[idx].hash);
            self.nodes[idx].chain = self.buckets[bucket];
            self.buckets[bucket] = idx as u32;
        }
    }

    /// Removes a node from its hash bucket.
    fn unchain(&mut self, idx: u32) {
        let after = self.nodes[idx as usize].chain;
        let bucket = self.bucket(self.nodes[idx as usize].hash);
        if self.buckets[bucket] == idx {
            self.buckets[bucket] = after;

            return;
        }

        let mut cur = self.buckets[bucket];
        while self.nodes[cur as usize].chain != idx {
            cur = self.nodes[cur as usize].chain;
        }

        self.nodes[cur as usize].chain = after;
    }

    /// Removes a node from the usage list.
    fn unlink(&mut self, idx: u32) {
        let Node { prev, next, .. } = self.nodes[idx as usize];

        match prev {
            NIL => self.front = next,
            prev => self.nodes[prev as usize].next = next,
        }

        match next {
            NIL => self.back = prev,
            next => self.nodes[next as usize].prev = prev,
        }
    }

    /// Adds an unlinked node to the end of the usage list.
    fn link_back(&mut self, idx: u32) {
        let prev = self.back;
        let node = &mut self.nodes[idx as usize];
        node.prev = prev;
        node.next = NIL;
        self.back = idx;

        match prev {
            NIL => self.front = idx,
            prev => self.nodes[prev as usize].next = idx,
        }
    }
}
