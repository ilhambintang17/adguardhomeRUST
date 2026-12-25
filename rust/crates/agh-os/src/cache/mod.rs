//! Least-recently used caches with the eviction rules of the Go originals.
//!
//! [`ByteCache`] replaces `golibs/cache/bytecache` and holds, among other
//! things, up to 4 MB of DNS responses.  [`LruCache`] replaces the LRU mode of
//! `bluele/gcache` and is limited by the number of entries.
//!
//! # Design
//!
//! Both caches are one [`parking_lot::Mutex`] around a slab: a single vector of
//! nodes that are linked by `u32` indexes.  Every node is in two lists at once,
//! the chain of its hash bucket and the usage list.  Compared with a map of
//! separately allocated list items, an entry costs one allocation instead of
//! three, and the bookkeeping is 40 bytes of node plus 4 to 8 bytes of bucket.
//!
//! An entry of a [`ByteCache`] is one reference-counted buffer with the key and
//! the value one after the other.  A hit clones the reference, so the value is
//! never copied, and an entry that is evicted while a query still uses it stays
//! alive until that query drops it.
//!
//! There are no shards.  The size limits and the eviction order of the original
//! apply to the cache as a whole: with shards, a full shard would evict entries
//! while the others have room, and the largest element that fits would shrink.
//! The lock is held only for a bucket lookup and a relink.  Hashing, building
//! the entry, and everything that the caller does with the value happen outside
//! of it.
//!
//! Hashes are keyed with random data, since clients choose the keys.

mod bytes;
mod count;
mod slab;

pub use bytes::{ByteCache, ByteCacheConfig, CachedBytes, Stats};
pub use count::LruCache;
