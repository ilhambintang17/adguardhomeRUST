//! The database: two meta pages, a list of free pages, and a tree of buckets,
//! each of which is a tree.  A transaction never changes a page that the last
//! meta page can reach, so a crash leaves the state before or after it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::disk::Disk;
use crate::page::{self, BUCKET, Branch, Child, Node};
use crate::{Error, Result};

const MAGIC: u32 = 0xED0C_DAED;
const VERSION: u32 = 2;
const PAGE_SIZE: usize = 4096;
/// The page of the free list when a database does not store one.
const NO_FREELIST: u64 = u64::MAX;
const MAX_KEY: usize = 32768;
const MAX_VALUE: usize = (1 << 31) - 2;
const MAX_TXID: u64 = u64::MAX - 1;
/// Trees of real files are a few pages deep; a deeper one has a loop.
const MAX_DEPTH: usize = 64;
/// The bytes of a meta page after the page header.
const META_LEN: usize = 64;
/// A page must hold the page header and the whole meta payload.
const MIN_PAGE_SIZE: u32 = (page::HEADER + META_LEN) as u32;
/// A bucket value begins with its root page and its sequence.
const BUCKET_HEADER: usize = 16;

#[derive(Debug, Clone, Copy)]
struct Meta {
    page_size: u32,
    root: u64,
    sequence: u64,
    freelist: u64,
    /// The first page after the ones in use.
    pgid: u64,
    txid: u64,
}

impl Meta {
    fn parse(b: &[u8]) -> Result<Self> {
        let b = b
            .get(page::HEADER..page::HEADER + META_LEN)
            .ok_or(Error::Invalid)?;
        if page::u32_at(b, 0) != MAGIC {
            return Err(Error::Invalid);
        }
        if page::u32_at(b, 4) != VERSION {
            return Err(Error::VersionMismatch);
        }
        if page::u64_at(b, 56) != fnv(&b[..56]) {
            return Err(Error::Checksum);
        }

        Ok(Self {
            page_size: page::u32_at(b, 8),
            root: page::u64_at(b, 16),
            sequence: page::u64_at(b, 24),
            freelist: page::u64_at(b, 32),
            pgid: page::u64_at(b, 40),
            txid: page::u64_at(b, 48),
        })
    }

    /// The whole meta page.
    fn page(&self) -> Vec<u8> {
        let mut b = vec![0; self.page_size as usize];
        page::put_header(&mut b, self.txid % 2, page::META, 0, 0);
        let m = &mut b[page::HEADER..page::HEADER + META_LEN];
        page::put(m, 0, &MAGIC.to_le_bytes());
        page::put(m, 4, &VERSION.to_le_bytes());
        page::put(m, 8, &self.page_size.to_le_bytes());
        for (i, v) in [
            self.root,
            self.sequence,
            self.freelist,
            self.pgid,
            self.txid,
        ]
        .into_iter()
        .enumerate()
        {
            page::put(m, 16 + 8 * i, &v.to_le_bytes());
        }
        let sum = fnv(&m[..56]);
        page::put(m, 56, &sum.to_le_bytes());

        b
    }
}

/// FNV-1a.
fn fnv(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    })
}

/// An open database.  Other processes are locked out until it is dropped.
#[derive(Debug)]
pub struct Db {
    pub(crate) disk: Disk,
    meta: Meta,
    free: BTreeSet<u64>,
    /// A commit failed while it wrote the meta page, which may be in the file
    /// but not yet on disk.
    unsynced: bool,
    /// The file could not be read after that, so nothing may be written.
    lost: bool,
}

struct PageSpan {
    header: [u8; page::HEADER],
    offset: u64,
    pages: u64,
    len: u64,
}

impl Db {
    /// Opens or creates the database.  It waits for the lock of another process
    /// for `timeout`, or forever without one.
    pub fn open(path: impl AsRef<Path>, mode: u32, timeout: Option<Duration>) -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(mode)
            .open(path)?;
        lock(&file, timeout)?;
        if file.metadata()?.len() == 0 {
            init(&file)?;
        }

        let meta = read_meta(&file)?;
        let mut db = Self {
            disk: Disk::new(file),
            meta,
            free: BTreeSet::new(),
            unsynced: false,
            lost: false,
        };
        db.free = db.read_freelist()?;

        Ok(db)
    }

    /// Begins a transaction.  Without [`Tx::commit`] it changes nothing.
    pub fn begin(&mut self) -> Result<Tx<'_>> {
        Ok(Tx {
            root: Child::Disk(self.meta.root),
            buckets: BTreeMap::new(),
            pages: Pages {
                avail: self.free.clone(),
                pending: BTreeSet::new(),
                pgid: self.meta.pgid,
                writes: Vec::new(),
            },
            failed: false,
            db: self,
        })
    }

    /// The tree of a bucket in the file.
    #[cfg(test)]
    pub(crate) fn root_of(&self, name: &[u8]) -> Result<Child> {
        let (_, value) = self
            .find(&Child::Disk(self.meta.root), name, 0)?
            .ok_or(Error::BucketNotFound)?;

        Ok(Bucket::parse(&value)?.root)
    }

    fn page_size(&self) -> usize {
        self.meta.page_size as usize
    }

    fn write_meta(&mut self, meta: &Meta) -> std::io::Result<()> {
        let offset = meta.txid % 2 * u64::from(meta.page_size);
        self.disk.write(&meta.page(), offset)?;

        self.disk.sync()
    }

    /// Takes the state that the file has after a failed write of a meta page,
    /// which may be the one before or after it, like the rollback of Go.
    fn reload(&mut self) {
        self.unsynced = true;
        let state = read_meta(&self.disk.file).and_then(|meta| {
            self.meta = meta;
            self.read_freelist()
        });
        match state {
            Ok(free) => self.free = free,
            Err(_) => self.lost = true,
        }
    }

    /// Checks the page header and describes its logical span without reading
    /// overflow pages into memory.
    fn read_page_span(&self, id: u64) -> Result<PageSpan> {
        const BAD: Error = Error::Corrupt("page out of bounds");

        if id < 2 || id >= self.meta.pgid {
            return Err(BAD);
        }
        let offset = id.checked_mul(u64::from(self.meta.page_size)).ok_or(BAD)?;
        let mut header = [0; page::HEADER];
        self.disk.file.read_exact_at(&mut header, offset)?;
        if page::u64_at(&header, 0) != id {
            return Err(Error::Corrupt("wrong page number"));
        }
        let pages = u64::from(page::u32_at(&header, 12))
            .checked_add(1)
            .ok_or(BAD)?;
        if pages > self.meta.pgid - id {
            return Err(BAD);
        }
        let len = pages
            .checked_mul(u64::from(self.meta.page_size))
            .ok_or(BAD)?;
        let end = offset.checked_add(len).ok_or(BAD)?;
        if end > self.disk.file.metadata()?.len() {
            return Err(BAD);
        }

        Ok(PageSpan {
            header,
            offset,
            pages,
            len,
        })
    }

    /// Reads a prefix of a page's logical span.
    fn read_page_prefix(&self, span: &PageSpan, len: usize) -> Result<Vec<u8>> {
        const BAD: Error = Error::Corrupt("page out of bounds");

        let len_u64 = u64::try_from(len).map_err(|_| BAD)?;
        if len < page::HEADER || len_u64 > span.len {
            return Err(BAD);
        }
        let mut data = vec![0; len];
        data[..page::HEADER].copy_from_slice(&span.header);
        if len > page::HEADER {
            let offset = span.offset.checked_add(page::HEADER as u64).ok_or(BAD)?;
            self.disk
                .file
                .read_exact_at(&mut data[page::HEADER..], offset)?;
        }

        Ok(data)
    }

    /// Reads one key or value range without materializing the gaps.
    fn read_page_range(&self, span: &PageSpan, from: usize, len: usize) -> Result<Vec<u8>> {
        const BAD: Error = Error::Corrupt("element out of its page");

        self.validate_page_range(span, from, len)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let offset = span
            .offset
            .checked_add(u64::try_from(from).map_err(|_| BAD)?)
            .ok_or(BAD)?;
        let mut data = vec![0; len];
        self.disk.file.read_exact_at(&mut data, offset)?;

        Ok(data)
    }

    /// Checks a descriptor range without loading its contents.
    fn validate_page_range(&self, span: &PageSpan, from: usize, len: usize) -> Result<()> {
        const BAD: Error = Error::Corrupt("element out of its page");

        let end = from.checked_add(len).ok_or(BAD)?;
        if u64::try_from(end).map_err(|_| BAD)? > span.len {
            return Err(BAD);
        }

        Ok(())
    }

    /// Returns the node and the number of its pages.
    pub(crate) fn read_node(&self, id: u64) -> Result<(Node, u64)> {
        const BAD: Error = Error::Corrupt("element out of its page");

        let span = self.read_page_span(id)?;
        let table_len = page::element_table_len(&span.header)?;
        let table_len_u64 = u64::try_from(table_len).map_err(|_| BAD)?;
        if table_len_u64 > span.len {
            return Err(BAD);
        }
        let table = self.read_page_prefix(&span, table_len)?;
        let node = page::parse_ranges(&table, span.len, |ranges| {
            let mut values: Vec<Option<page::Bytes>> =
                std::iter::repeat_with(|| None).take(ranges.len()).collect();
            let mut intervals = Vec::with_capacity(ranges.len());
            for (index, &(from, len)) in ranges.iter().enumerate() {
                let end = from.checked_add(len).ok_or(BAD)?;
                if u64::try_from(end).map_err(|_| BAD)? > span.len {
                    return Err(BAD);
                }
                if len == 0 {
                    values[index] = Some(page::Bytes::owned(Vec::new()));
                } else {
                    intervals.push((from, end, index));
                }
            }
            intervals.sort_unstable_by_key(|&(from, end, _)| (from, end));

            let mut first = 0;
            while first < intervals.len() {
                let start = intervals[first].0;
                let mut end = intervals[first].1;
                let mut after = first + 1;
                while after < intervals.len() && intervals[after].0 <= end {
                    end = end.max(intervals[after].1);
                    after += 1;
                }

                let mut data = vec![0; end.checked_sub(start).ok_or(BAD)?];
                let offset = span
                    .offset
                    .checked_add(u64::try_from(start).map_err(|_| BAD)?)
                    .ok_or(BAD)?;
                self.disk.file.read_exact_at(&mut data, offset)?;
                let backing: Arc<[u8]> = Arc::from(data);
                for &(from, to, index) in &intervals[first..after] {
                    values[index] = Some(page::Bytes::shared(
                        Arc::clone(&backing),
                        from - start..to - start,
                    )?);
                }

                first = after;
            }

            values.into_iter().map(|value| value.ok_or(BAD)).collect()
        })?;

        Ok((node, span.pages))
    }

    /// Finds one key without reading unrelated values from its leaf page.
    fn find_page(&self, id: u64, key: &[u8], depth: usize) -> Result<Option<(u32, Vec<u8>)>> {
        const BAD: Error = Error::Corrupt("element out of its page");

        if depth > MAX_DEPTH {
            return Err(Error::Corrupt("tree too deep"));
        }
        let span = self.read_page_span(id)?;
        let table_len = page::element_table_len(&span.header)?;
        if u64::try_from(table_len).map_err(|_| BAD)? > span.len {
            return Err(BAD);
        }
        let table = self.read_page_prefix(&span, table_len)?;
        let flags = page::u16_at(&table, 8);
        let count = usize::from(page::u16_at(&table, 10));

        if flags == page::LEAF {
            let mut low = 0;
            let mut high = count;
            while low < high {
                let middle = low + (high - low) / 2;
                let (from, len) = element_key_range(&table, flags, middle)?;
                if self.read_page_range(&span, from, len)?.as_slice() < key {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            if low == count {
                return Ok(None);
            }
            let at = page::HEADER + low * page::ELEMENT;
            let (key_from, key_len) = element_key_range(&table, flags, low)?;
            if self.read_page_range(&span, key_from, key_len)?.as_slice() != key {
                return Ok(None);
            }
            let value_from = key_from.checked_add(key_len).ok_or(BAD)?;
            let value_len = usize::try_from(page::u32_at(&table, at + 12)).map_err(|_| BAD)?;
            let value = self.read_page_range(&span, value_from, value_len)?;

            return Ok(Some((page::u32_at(&table, at), value)));
        }

        if flags != page::BRANCH || count == 0 {
            return Err(Error::Corrupt("unexpected page type"));
        }
        let mut low = 0;
        let mut high = count;
        while low < high {
            let middle = low + (high - low) / 2;
            let (from, len) = element_key_range(&table, flags, middle)?;
            if self.read_page_range(&span, from, len)?.as_slice() <= key {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        let at = page::HEADER + low.saturating_sub(1) * page::ELEMENT;
        let child = page::u64_at(&table, at + 8);

        self.find(&Child::Disk(child), key, depth + 1)
    }

    fn read_freelist(&self) -> Result<BTreeSet<u64>> {
        const BAD: Error = Error::Corrupt("bad freelist");

        if self.meta.freelist == NO_FREELIST {
            // Every page that no tree uses is free.
            let mut used = BTreeSet::new();
            self.walk_pages(&Child::Disk(self.meta.root), &mut used, 0)?;

            return Ok((2..self.meta.pgid).filter(|p| !used.contains(p)).collect());
        }

        let span = self.read_page_span(self.meta.freelist)?;
        if page::u16_at(&span.header, 8) != page::FREELIST {
            return Err(BAD);
        }
        let short_count = page::u16_at(&span.header, 10);
        let ids_offset = if short_count == 0xFFFF {
            page::HEADER + 8
        } else {
            page::HEADER
        };
        let prefix = self.read_page_prefix(&span, ids_offset)?;
        let count = if short_count == 0xFFFF {
            page::u64_at(&prefix, page::HEADER)
        } else {
            u64::from(short_count)
        };
        let ids_len = count.checked_mul(8).ok_or(BAD)?;
        let ids_len = usize::try_from(ids_len).map_err(|_| BAD)?;
        let len = ids_offset.checked_add(ids_len).ok_or(BAD)?;
        if u64::try_from(len).map_err(|_| BAD)? > span.len {
            return Err(BAD);
        }
        let data = self.read_page_prefix(&span, len)?;
        let ids = &data[ids_offset..];
        let count = usize::try_from(count).map_err(|_| BAD)?;

        let mut free = BTreeSet::new();
        let own = self.meta.freelist..self.meta.freelist + span.pages;
        for i in 0..count {
            let id = page::u64_at(ids, 8 * i);
            if id < 2 || id >= self.meta.pgid || own.contains(&id) || !free.insert(id) {
                return Err(BAD);
            }
        }

        Ok(free)
    }

    /// Adds every page of a tree, and of the buckets in it, to `used`.
    fn walk_pages(&self, tree: &Child, used: &mut BTreeSet<u64>, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt("tree too deep"));
        }
        match tree {
            Child::Mem(node) => match &**node {
                Node::Branch(items) => {
                    for item in items {
                        self.walk_pages(&item.child, used, depth + 1)?;
                    }
                }
                Node::Leaf(entries) => {
                    for entry in entries.iter().filter(|entry| entry.flags & BUCKET != 0) {
                        let bucket = Bucket::parse(entry.value.as_slice())?;
                        self.walk_pages(&bucket.root, used, depth + 1)?;
                    }
                }
            },
            Child::Disk(id) => {
                let span = self.read_page_span(*id)?;
                let span_end = id
                    .checked_add(span.pages)
                    .ok_or(Error::Corrupt("page out of bounds"))?;
                for page_id in *id..span_end {
                    if !used.insert(page_id) {
                        return Err(Error::Corrupt("page used twice"));
                    }
                }

                const BAD: Error = Error::Corrupt("element out of its page");
                let table_len = page::element_table_len(&span.header)?;
                if u64::try_from(table_len).map_err(|_| BAD)? > span.len {
                    return Err(BAD);
                }
                let table = self.read_page_prefix(&span, table_len)?;
                let flags = page::u16_at(&table, 8);
                let count = usize::from(page::u16_at(&table, 10));
                if flags == page::BRANCH && count > 0 {
                    for index in 0..count {
                        let at = page::HEADER + index * page::ELEMENT;
                        let (key_from, key_len) = element_key_range(&table, flags, index)?;
                        self.validate_page_range(&span, key_from, key_len)?;
                        let child = page::u64_at(&table, at + 8);
                        self.walk_pages(&Child::Disk(child), used, depth + 1)?;
                    }
                } else if flags == page::LEAF {
                    for index in 0..count {
                        let at = page::HEADER + index * page::ELEMENT;
                        let (key_from, key_len) = element_key_range(&table, flags, index)?;
                        self.validate_page_range(&span, key_from, key_len)?;
                        let value_from = key_from.checked_add(key_len).ok_or(BAD)?;
                        let value_len =
                            usize::try_from(page::u32_at(&table, at + 12)).map_err(|_| BAD)?;
                        self.validate_page_range(&span, value_from, value_len)?;
                        if page::u32_at(&table, at) & BUCKET != 0 {
                            self.walk_bucket_value(&span, value_from, value_len, used, depth + 1)?;
                        }
                    }
                } else {
                    return Err(Error::Corrupt("unexpected page type"));
                }
            }
        }

        Ok(())
    }

    /// Marks a bucket's pages without reading its unrelated value tail.
    fn walk_bucket_value(
        &self,
        span: &PageSpan,
        from: usize,
        len: usize,
        used: &mut BTreeSet<u64>,
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt("tree too deep"));
        }
        if len < BUCKET_HEADER {
            return Err(Error::Corrupt("short bucket"));
        }

        let header = self.read_page_range(span, from, BUCKET_HEADER)?;
        let root = page::u64_at(&header, 0);
        if root != 0 {
            return self.walk_pages(&Child::Disk(root), used, depth);
        }

        let inline_from = from
            .checked_add(BUCKET_HEADER)
            .ok_or(Error::Corrupt("element out of its page"))?;
        self.walk_inline_bucket(span, inline_from, len - BUCKET_HEADER, used, depth)
    }

    /// Marks bucket children in an inline leaf while leaving ordinary values unread.
    fn walk_inline_bucket(
        &self,
        span: &PageSpan,
        from: usize,
        len: usize,
        used: &mut BTreeSet<u64>,
        depth: usize,
    ) -> Result<()> {
        const BAD: Error = Error::Corrupt("element out of its page");

        if depth > MAX_DEPTH {
            return Err(Error::Corrupt("tree too deep"));
        }
        if len < page::HEADER {
            return Err(Error::Corrupt("short page"));
        }

        let header = self.read_page_range(span, from, page::HEADER)?;
        let table_len = page::element_table_len(&header)?;
        if table_len > len {
            return Err(BAD);
        }
        let table = self.read_page_range(span, from, table_len)?;
        let flags = page::u16_at(&table, 8);
        if flags == page::BRANCH {
            return Err(Error::Corrupt("inline branch"));
        }
        if flags != page::LEAF {
            return Err(Error::Corrupt("unexpected page type"));
        }

        let count = usize::from(page::u16_at(&table, 10));
        for index in 0..count {
            let at = page::HEADER + index * page::ELEMENT;
            let (key_from, key_len) = element_key_range(&table, flags, index)?;
            let value_from = key_from.checked_add(key_len).ok_or(BAD)?;
            let value_len = usize::try_from(page::u32_at(&table, at + 12)).map_err(|_| BAD)?;
            if value_from
                .checked_add(value_len)
                .is_none_or(|end| end > len)
            {
                return Err(BAD);
            }

            let key_from = from.checked_add(key_from).ok_or(BAD)?;
            self.validate_page_range(span, key_from, key_len)?;
            let absolute_value_from = from.checked_add(value_from).ok_or(BAD)?;
            self.validate_page_range(span, absolute_value_from, value_len)?;
            if page::u32_at(&table, at) & BUCKET != 0 {
                self.walk_bucket_value(span, absolute_value_from, value_len, used, depth + 1)?;
            }
        }

        Ok(())
    }

    /// Returns the flags and value of a key.
    fn find(&self, tree: &Child, key: &[u8], depth: usize) -> Result<Option<(u32, Vec<u8>)>> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt("tree too deep"));
        }
        match tree {
            Child::Disk(id) => self.find_page(*id, key, depth),
            Child::Mem(node) => match &**node {
                Node::Leaf(entries) => {
                    let found = entries.binary_search_by(|e| e.key.as_slice().cmp(key));

                    Ok(found
                        .ok()
                        .map(|i| (entries[i].flags, entries[i].value.to_vec())))
                }
                Node::Branch(items) => {
                    self.find(&items[position(items, key)].child, key, depth + 1)
                }
            },
        }
    }

    /// Collects bucket names without loading ordinary values in leaf pages.
    fn walk_bucket_names(
        &self,
        tree: &Child,
        seen: &mut BTreeSet<u64>,
        depth: usize,
        names: &mut Vec<Vec<u8>>,
    ) -> Result<()> {
        const BAD: Error = Error::Corrupt("element out of its page");

        if depth > MAX_DEPTH {
            return Err(Error::Corrupt("tree too deep"));
        }
        match tree {
            Child::Mem(node) => match &**node {
                Node::Leaf(entries) => {
                    for entry in entries.iter().filter(|entry| entry.flags & BUCKET != 0) {
                        names.push(entry.key.to_vec());
                    }
                }
                Node::Branch(items) => {
                    for item in items {
                        self.walk_bucket_names(&item.child, seen, depth + 1, names)?;
                    }
                }
            },
            Child::Disk(id) => {
                let span = self.read_page_span(*id)?;
                let span_end = id
                    .checked_add(span.pages)
                    .ok_or(Error::Corrupt("page out of bounds"))?;
                for page_id in *id..span_end {
                    if !seen.insert(page_id) {
                        return Err(Error::Corrupt("page used twice"));
                    }
                }
                let table_len = page::element_table_len(&span.header)?;
                if u64::try_from(table_len).map_err(|_| BAD)? > span.len {
                    return Err(BAD);
                }
                let table = self.read_page_prefix(&span, table_len)?;
                let flags = page::u16_at(&table, 8);
                let count = usize::from(page::u16_at(&table, 10));
                if flags == page::LEAF {
                    for index in 0..count {
                        let at = page::HEADER + index * page::ELEMENT;
                        if page::u32_at(&table, at) & BUCKET != 0 {
                            let (from, len) = element_key_range(&table, flags, index)?;
                            names.push(self.read_page_range(&span, from, len)?);
                        }
                    }
                } else if flags == page::BRANCH && count > 0 {
                    for index in 0..count {
                        let at = page::HEADER + index * page::ELEMENT;
                        let child = page::u64_at(&table, at + 8);
                        self.walk_bucket_names(&Child::Disk(child), seen, depth + 1, names)?;
                    }
                } else {
                    return Err(Error::Corrupt("unexpected page type"));
                }
            }
        }

        Ok(())
    }

    /// Calls `f` for every key of a tree, in order.
    fn walk(
        &self,
        tree: &Child,
        seen: &mut BTreeSet<u64>,
        depth: usize,
        f: &mut impl FnMut(&page::Entry),
    ) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(Error::Corrupt("tree too deep"));
        }
        let read;
        let node = match tree {
            Child::Mem(node) => node,
            Child::Disk(id) => {
                if !seen.insert(*id) {
                    return Err(Error::Corrupt("page used twice"));
                }
                read = self.read_node(*id)?.0;
                &read
            }
        };
        match node {
            Node::Leaf(entries) => entries.iter().for_each(f),
            Node::Branch(items) => {
                for item in items {
                    self.walk(&item.child, seen, depth + 1, f)?;
                }
            }
        }

        Ok(())
    }
}

/// The child of a branch that holds `key`.
fn position(items: &[Branch], key: &[u8]) -> usize {
    items
        .partition_point(|b| b.key.as_slice() <= key)
        .saturating_sub(1)
}

/// Returns the byte range of one key in a leaf or branch descriptor.
fn element_key_range(data: &[u8], flags: u16, index: usize) -> Result<(usize, usize)> {
    const BAD: Error = Error::Corrupt("element out of its page");

    let at = page::HEADER
        .checked_add(index.checked_mul(page::ELEMENT).ok_or(BAD)?)
        .ok_or(BAD)?;
    let (offset_at, size_at) = match flags {
        page::LEAF => (at + 4, at + 8),
        page::BRANCH => (at, at + 4),
        _ => return Err(Error::Corrupt("unexpected page type")),
    };
    let from = at
        .checked_add(usize::try_from(page::u32_at(data, offset_at)).map_err(|_| BAD)?)
        .ok_or(BAD)?;
    let len = usize::try_from(page::u32_at(data, size_at)).map_err(|_| BAD)?;

    Ok((from, len))
}

fn lock(file: &File, timeout: Option<Duration>) -> Result<()> {
    const RETRY: Duration = Duration::from_millis(50);

    let start = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::Error(e)) if e.kind() != ErrorKind::Interrupted => {
                return Err(e.into());
            }
            Err(_) => {}
        }
        if timeout.is_some_and(|t| start.elapsed() > t.saturating_sub(RETRY)) {
            return Err(Error::Timeout);
        }
        thread::sleep(RETRY);
    }
}

/// Writes the pages of an empty database.
fn init(file: &File) -> Result<()> {
    let mut data = Vec::with_capacity(4 * PAGE_SIZE);
    for txid in 0..2 {
        let meta = Meta {
            page_size: PAGE_SIZE as u32,
            root: 3,
            sequence: 0,
            freelist: 2,
            pgid: 4,
            txid,
        };
        data.extend(meta.page());
    }
    data.resize(4 * PAGE_SIZE, 0);
    page::put_header(&mut data[2 * PAGE_SIZE..], 2, page::FREELIST, 0, 0);
    page::write_leaf(&mut data[3 * PAGE_SIZE..], 3, 0, &[]);
    file.write_all_at(&data, 0)?;
    file.sync_data()?;

    Ok(())
}

/// Chooses the newest meta page that is whole.
fn read_meta(file: &File) -> Result<Meta> {
    let len = file.metadata()?.len();
    let meta_at = |offset: u64| {
        let mut b = [0; page::HEADER + META_LEN];
        match file.read_exact_at(&mut b, offset) {
            Ok(()) => Meta::parse(&b),
            Err(_) => Err(Error::Invalid),
        }
    };

    // The page size is in the first meta page, or in the second, whose place
    // depends on it.
    let first = meta_at(0);
    let page_size = match &first {
        Ok(m) => m.page_size,
        Err(_) => (0..=14)
            .map(|i| 1024u64 << i)
            .take_while(|&at| at + 1024 < len)
            .find_map(|at| meta_at(at).ok())
            .map(|m| m.page_size)
            .or((len >= PAGE_SIZE as u64).then_some(PAGE_SIZE as u32))
            .ok_or(Error::Invalid)?,
    };
    if page_size < MIN_PAGE_SIZE {
        return Err(Error::Invalid);
    }

    let mut meta = match (first, meta_at(u64::from(page_size))) {
        (Ok(a), Ok(b)) => {
            if b.txid > a.txid {
                b
            } else {
                a
            }
        }
        (Ok(m), Err(_)) | (Err(_), Ok(m)) => m,
        (Err(e), Err(_)) => return Err(e),
    };
    meta.page_size = page_size;
    let end = meta.pgid.checked_mul(u64::from(page_size));
    if meta.pgid < 2 || end.is_none_or(|end| end > len) || meta.txid > MAX_TXID {
        return Err(Error::Invalid);
    }

    Ok(meta)
}

struct Bucket {
    root: Child,
    sequence: u64,
}

impl Bucket {
    fn parse(value: &[u8]) -> Result<Self> {
        if value.len() < BUCKET_HEADER {
            return Err(Error::Corrupt("short bucket"));
        }
        let root = match page::u64_at(value, 0) {
            // A small bucket is a page inside its value.
            0 => match page::parse(&value[BUCKET_HEADER..])? {
                node @ Node::Leaf(_) => Child::Mem(Box::new(node)),
                Node::Branch(_) => return Err(Error::Corrupt("inline branch")),
            },
            id => Child::Disk(id),
        };

        Ok(Self {
            root,
            sequence: page::u64_at(value, 8),
        })
    }
}

/// The pages that a transaction takes and leaves.
struct Pages {
    /// Free before the transaction.
    avail: BTreeSet<u64>,
    /// Freed by the transaction.  The meta page before it still uses them.
    pending: BTreeSet<u64>,
    pgid: u64,
    writes: Vec<(u64, Vec<u8>)>,
}

impl Pages {
    fn release(&mut self, id: u64, count: u64) -> Result<()> {
        for p in id..id + count {
            if self.avail.contains(&p) || !self.pending.insert(p) {
                return Err(Error::Corrupt("page freed twice"));
            }
        }

        Ok(())
    }

    /// Returns the first of `count` pages in a row.
    fn alloc(&mut self, count: u64) -> u64 {
        let (mut start, mut len) = (0, 0);
        for &id in &self.avail {
            if len > 0 && id == start + len {
                len += 1;
            } else {
                (start, len) = (id, 1);
            }
            if len == count {
                break;
            }
        }
        if len == count {
            for id in start..start + count {
                self.avail.remove(&id);
            }

            return start;
        }
        let start = self.pgid;
        self.pgid += count;

        start
    }

    /// Takes pages for `size` bytes and lets `fill` write them.
    fn write(
        &mut self,
        page_size: usize,
        size: usize,
        fill: impl FnOnce(&mut [u8], u64, u32),
    ) -> u64 {
        let count = size.div_ceil(page_size);
        let id = self.alloc(count as u64);
        let mut data = vec![0; count * page_size];
        fill(&mut data, id, (count - 1) as u32);
        self.writes.push((id, data));

        id
    }
}

/// A key and its value.  A bucket inside the bucket has no value.
pub type Entry = (Vec<u8>, Option<Vec<u8>>);

/// A transaction.  Dropping it rolls it back.
pub struct Tx<'db> {
    db: &'db mut Db,
    /// The tree of the buckets.
    root: Child,
    /// The buckets that were changed.
    buckets: BTreeMap<Vec<u8>, Bucket>,
    pages: Pages,
    /// A change stopped in the middle, so nothing can be committed.
    failed: bool,
}

impl Tx<'_> {
    /// The names of the buckets, in order.
    pub fn buckets(&self) -> Result<Vec<Vec<u8>>> {
        let mut names = Vec::new();
        self.db
            .walk_bucket_names(&self.root, &mut BTreeSet::new(), 0, &mut names)?;

        Ok(names)
    }

    /// All keys of a bucket, in order.
    pub fn entries(&self, bucket: &[u8]) -> Result<Vec<Entry>> {
        let mut entries = Vec::new();
        self.with_bucket(bucket, |tree| {
            self.db.walk(tree, &mut BTreeSet::new(), 0, &mut |e| {
                let value = (e.flags & BUCKET == 0).then(|| e.value.to_vec());
                entries.push((e.key.to_vec(), value));
            })
        })?;

        Ok(entries)
    }

    /// The value of a key, if it is there.
    pub fn get(&self, bucket: &[u8], key: &[u8]) -> Result<Option<Vec<u8>>> {
        let found = self.with_bucket(bucket, |tree| self.db.find(tree, key, 0))?;

        Ok(found.and_then(|(flags, value)| (flags & BUCKET == 0).then_some(value)))
    }

    pub fn put(&mut self, bucket: &[u8], key: &[u8], value: &[u8]) -> Result<()> {
        let found = self.with_bucket(bucket, |tree| self.db.find(tree, key, 0))?;
        if key.is_empty() {
            return Err(Error::KeyRequired);
        }
        if key.len() > MAX_KEY {
            return Err(Error::KeyTooLarge);
        }
        if value.len() > MAX_VALUE {
            return Err(Error::ValueTooLarge);
        }
        if found.is_some_and(|(flags, _)| flags & BUCKET != 0) {
            return Err(Error::IncompatibleValue);
        }

        let entry = page::Entry {
            flags: 0,
            key: key.to_vec().into(),
            value: value.to_vec().into(),
        };
        self.change(|db, pages, root, buckets| {
            let bucket = open_bucket(db, root, buckets, bucket)?;
            insert(db, pages, &mut bucket.root, entry, 0)
        })
    }

    /// Removes a key.  A missing key is no error.
    pub fn delete(&mut self, bucket: &[u8], key: &[u8]) -> Result<()> {
        match self.with_bucket(bucket, |tree| self.db.find(tree, key, 0))? {
            None => Ok(()),
            Some((flags, _)) if flags & BUCKET != 0 => Err(Error::IncompatibleValue),
            Some(_) => self.change(|db, pages, root, buckets| {
                let bucket = open_bucket(db, root, buckets, bucket)?;
                remove(db, pages, &mut bucket.root, key, 0)
            }),
        }
    }

    pub fn create_bucket_if_not_exists(&mut self, name: &[u8]) -> Result<()> {
        if name.is_empty() {
            return Err(Error::BucketNameRequired);
        }
        match self.db.find(&self.root, name, 0)? {
            Some((flags, _)) if flags & BUCKET != 0 => return Ok(()),
            Some(_) => return Err(Error::IncompatibleValue),
            None => {}
        }

        let entry = page::Entry {
            flags: BUCKET,
            key: name.to_vec().into(),
            // Replaced at commit.
            value: inline(0, &[]).into(),
        };
        self.change(|db, pages, root, buckets| {
            insert(db, pages, root, entry, 0)?;
            let bucket = Bucket {
                root: Child::Mem(Box::new(Node::empty())),
                sequence: 0,
            };
            buckets.insert(name.to_vec(), bucket);

            Ok(())
        })
    }

    pub fn delete_bucket(&mut self, name: &[u8]) -> Result<()> {
        let value = match self.db.find(&self.root, name, 0)? {
            None => return Err(Error::BucketNotFound),
            Some((flags, _)) if flags & BUCKET == 0 => return Err(Error::IncompatibleValue),
            Some((_, value)) => value,
        };

        // The value still names the pages that the bucket had before the
        // transaction.  Some of them may have been released by changes.
        self.change(|db, pages, root, buckets| {
            let mut used = BTreeSet::new();
            db.walk_pages(&Bucket::parse(&value)?.root, &mut used, 0)?;
            if !used.is_disjoint(&pages.avail) {
                return Err(Error::Corrupt("page freed twice"));
            }
            pages.pending.extend(used);
            buckets.remove(name);
            remove(db, pages, root, name, 0)
        })
    }

    /// Makes the changes permanent.
    pub fn commit(mut self) -> Result<()> {
        if self.failed {
            return Err(Error::Corrupt("transaction failed before"));
        }
        if self.db.lost {
            return Err(Error::Corrupt("unknown state after a failed commit"));
        }
        if self.db.meta.txid >= MAX_TXID {
            return Err(Error::Corrupt("transaction ID exhausted"));
        }
        // The pages that the meta page before this one uses must not be
        // written over until this one is surely on disk.
        if self.db.unsynced {
            let meta = self.db.meta;
            self.db.write_meta(&meta)?;
            self.db.unsynced = false;
        }
        let page_size = self.db.page_size();

        for (name, mut bucket) in std::mem::take(&mut self.buckets) {
            settle(self.db, &mut self.pages, &mut bucket.root)?;
            let value = match bucket.root {
                Child::Mem(node) => match *node {
                    Node::Leaf(entries) if inlineable(&entries, page_size) => {
                        inline(bucket.sequence, &entries)
                    }
                    node => {
                        let root = spill_root(&mut self.pages, page_size, node);
                        header(root, bucket.sequence)
                    }
                },
                Child::Disk(root) => header(root, bucket.sequence),
            };
            let entry = page::Entry {
                flags: BUCKET,
                key: name.into(),
                value: value.into(),
            };
            insert(self.db, &mut self.pages, &mut self.root, entry, 0)?;
        }

        settle(self.db, &mut self.pages, &mut self.root)?;
        let root = match self.root {
            Child::Mem(node) => spill_root(&mut self.pages, page_size, *node),
            Child::Disk(id) => id,
        };

        if self.db.meta.freelist != NO_FREELIST {
            let old = self.db.read_page_span(self.db.meta.freelist)?;
            self.pages.release(self.db.meta.freelist, old.pages)?;
        }
        // Taking pages for the list only makes it shorter.
        let count = self.pages.avail.len() + self.pages.pending.len();
        let size = page::HEADER + 8 * (count + usize::from(count >= 0xFFFF));
        let freelist = self.pages.alloc(size.div_ceil(page_size) as u64);
        let free: BTreeSet<u64> = &self.pages.avail | &self.pages.pending;
        let mut data = vec![0; size.div_ceil(page_size) * page_size];
        let overflow = (data.len() / page_size - 1) as u32;
        page::put_header(
            &mut data,
            freelist,
            page::FREELIST,
            free.len().min(0xFFFF) as u16,
            overflow,
        );
        let long = (free.len() >= 0xFFFF).then_some(free.len() as u64);
        for (i, id) in long.iter().chain(&free).enumerate() {
            page::put(&mut data, page::HEADER + 8 * i, &id.to_le_bytes());
        }
        self.pages.writes.push((freelist, data));

        let meta = Meta {
            root,
            freelist,
            pgid: self.pages.pgid,
            txid: self.db.meta.txid + 1,
            ..self.db.meta
        };
        for (id, data) in &self.pages.writes {
            self.db.disk.write(data, id * page_size as u64)?;
        }
        self.db.disk.sync()?;
        if let Err(e) = self.db.write_meta(&meta) {
            self.db.reload();

            return Err(e.into());
        }
        self.db.meta = meta;
        self.db.free = free;

        Ok(())
    }

    /// Calls `f` with the tree of a bucket.
    fn with_bucket<T>(&self, name: &[u8], f: impl FnOnce(&Child) -> Result<T>) -> Result<T> {
        if let Some(bucket) = self.buckets.get(name) {
            return f(&bucket.root);
        }
        match self.db.find(&self.root, name, 0)? {
            Some((flags, value)) if flags & BUCKET != 0 => f(&Bucket::parse(&value)?.root),
            _ => Err(Error::BucketNotFound),
        }
    }

    /// Runs a change and remembers if it failed halfway.
    fn change(
        &mut self,
        f: impl FnOnce(&Db, &mut Pages, &mut Child, &mut BTreeMap<Vec<u8>, Bucket>) -> Result<()>,
    ) -> Result<()> {
        let done = f(self.db, &mut self.pages, &mut self.root, &mut self.buckets);
        self.failed |= done.is_err();

        done
    }
}

/// The bucket to change.  The caller has checked that it exists.
fn open_bucket<'a>(
    db: &Db,
    root: &Child,
    buckets: &'a mut BTreeMap<Vec<u8>, Bucket>,
    name: &[u8],
) -> Result<&'a mut Bucket> {
    Ok(match buckets.entry(name.to_vec()) {
        std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::btree_map::Entry::Vacant(e) => {
            let (_, value) = db.find(root, name, 0)?.ok_or(Error::BucketNotFound)?;
            e.insert(Bucket::parse(&value)?)
        }
    })
}

/// Reads a page into memory to change it, and releases it.
fn load<'a>(db: &Db, pages: &mut Pages, child: &'a mut Child) -> Result<&'a mut Node> {
    if let Child::Disk(id) = *child {
        let (node, count) = db.read_node(id)?;
        pages.release(id, count)?;
        *child = Child::Mem(Box::new(node));
    }
    match child {
        Child::Mem(node) => Ok(node),
        Child::Disk(_) => Err(Error::Corrupt("page not loaded")),
    }
}

fn insert(
    db: &Db,
    pages: &mut Pages,
    tree: &mut Child,
    entry: page::Entry,
    depth: usize,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::Corrupt("tree too deep"));
    }
    match load(db, pages, tree)? {
        Node::Leaf(entries) => {
            match entries.binary_search_by(|e| e.key.as_slice().cmp(entry.key.as_slice())) {
                Ok(i) => entries[i] = entry,
                Err(i) => entries.insert(i, entry),
            }
        }
        Node::Branch(items) => {
            let i = position(items, entry.key.as_slice());
            insert(db, pages, &mut items[i].child, entry, depth + 1)?;
        }
    }

    Ok(())
}

/// Removes a key that is in the tree.
fn remove(db: &Db, pages: &mut Pages, tree: &mut Child, key: &[u8], depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(Error::Corrupt("tree too deep"));
    }
    match load(db, pages, tree)? {
        Node::Leaf(entries) => {
            if let Ok(i) = entries.binary_search_by(|e| e.key.as_slice().cmp(key)) {
                entries.remove(i);
            }
        }
        Node::Branch(items) => {
            let i = position(items, key);
            remove(db, pages, &mut items[i].child, key, depth + 1)?;
        }
    }

    Ok(())
}

/// Removes empty pages of a changed tree, merges small ones with a neighbor,
/// and drops branches with one child from the top.
fn settle(db: &Db, pages: &mut Pages, tree: &mut Child) -> Result<()> {
    if let Child::Mem(node) = tree {
        merge(db, pages, node)?;
    }
    while let Child::Mem(node) = tree {
        match &mut **node {
            Node::Branch(items) if items.len() == 1 => {
                if let Some(only) = items.pop() {
                    *tree = only.child;
                }
            }
            Node::Branch(items) if items.is_empty() => **node = Node::empty(),
            _ => break,
        }
    }

    Ok(())
}

fn merge(db: &Db, pages: &mut Pages, node: &mut Node) -> Result<()> {
    let Node::Branch(items) = node else {
        return Ok(());
    };
    for item in items.iter_mut() {
        if let Child::Mem(child) = &mut item.child {
            merge(db, pages, child)?;
        }
    }

    let mut i = 0;
    while i < items.len() {
        let small = match &items[i].child {
            Child::Mem(child) if child.len() == 0 => {
                items.remove(i);
                continue;
            }
            // A branch with one child has to go, however long its key is.
            Child::Mem(child) => {
                child.size() < db.page_size() / 4
                    || matches!(&**child, Node::Branch(b) if b.len() < 2)
            }
            Child::Disk(_) => false,
        };
        if !small || items.len() < 2 {
            i += 1;
            continue;
        }

        let left = i.saturating_sub(1);
        load(db, pages, &mut items[left].child)?;
        load(db, pages, &mut items[left + 1].child)?;
        let right = items.remove(left + 1);
        let into = load(db, pages, &mut items[left].child)?;
        match right.child {
            Child::Mem(from) => match (&mut *into, *from) {
                (Node::Leaf(a), Node::Leaf(b)) => a.extend(b),
                (Node::Branch(a), Node::Branch(b)) => {
                    a.extend(b);
                    // A lone child of either side now has neighbors.
                    merge(db, pages, into)?;
                }
                _ => return Err(Error::Corrupt("uneven tree")),
            },
            Child::Disk(_) => return Err(Error::Corrupt("page not loaded")),
        }
        i = left;
    }

    Ok(())
}

fn header(root: u64, sequence: u64) -> Vec<u8> {
    let mut value = root.to_le_bytes().to_vec();
    value.extend(sequence.to_le_bytes());

    value
}

/// The value of a bucket that is small enough to have no page.
fn inline(sequence: u64, entries: &[page::Entry]) -> Vec<u8> {
    let size = page::HEADER + entries.iter().map(page::Item::size).sum::<usize>();
    let mut value = header(0, sequence);
    value.resize(BUCKET_HEADER + size, 0);
    page::write_leaf(&mut value[BUCKET_HEADER..], 0, 0, entries);

    value
}

fn inlineable(entries: &[page::Entry], page_size: usize) -> bool {
    let size = page::HEADER + entries.iter().map(page::Item::size).sum::<usize>();

    size <= page_size / 4 && entries.iter().all(|e| e.flags & BUCKET == 0)
}

/// Writes the changed pages of a node and returns the pages that hold it.
fn spill(pages: &mut Pages, page_size: usize, node: Node) -> Vec<(Vec<u8>, u64)> {
    let mut out = Vec::new();
    match node {
        Node::Leaf(entries) => {
            let mut rest = entries.as_slice();
            for n in page::split(&entries, page_size) {
                let (part, tail) = rest.split_at(n);
                rest = tail;
                let size = page::HEADER + part.iter().map(page::Item::size).sum::<usize>();
                let id = pages.write(page_size, size, |b, id, overflow| {
                    page::write_leaf(b, id, overflow, part);
                });
                out.push((part.first().map(|e| e.key.to_vec()).unwrap_or_default(), id));
            }
        }
        Node::Branch(items) => {
            let mut flat = Vec::new();
            for item in items {
                match item.child {
                    Child::Disk(id) => flat.push(Branch {
                        key: item.key,
                        child: Child::Disk(id),
                    }),
                    Child::Mem(child) => flat.extend(
                        spill(pages, page_size, *child)
                            .into_iter()
                            .map(|(key, id)| Branch {
                                key: key.into(),
                                child: Child::Disk(id),
                            }),
                    ),
                }
            }
            let mut rest = flat.as_slice();
            for n in page::split(&flat, page_size) {
                let (part, tail) = rest.split_at(n);
                rest = tail;
                let size = page::HEADER + part.iter().map(page::Item::size).sum::<usize>();
                let part: Vec<_> = part
                    .iter()
                    .filter_map(|b| match b.child {
                        Child::Disk(id) => Some((b.key.to_vec(), id)),
                        Child::Mem(_) => None,
                    })
                    .collect();
                let id = pages.write(page_size, size, |b, id, overflow| {
                    page::write_branch(b, id, overflow, &part);
                });
                out.push((part.first().map(|p| p.0.clone()).unwrap_or_default(), id));
            }
        }
    }

    out
}

/// Writes a tree and returns its root page.
fn spill_root(pages: &mut Pages, page_size: usize, node: Node) -> u64 {
    let mut level = spill(pages, page_size, node);
    while let [_, _, ..] = level.as_slice() {
        let items = level
            .into_iter()
            .map(|(key, id)| Branch {
                key: key.into(),
                child: Child::Disk(id),
            })
            .collect();
        level = spill(pages, page_size, Node::Branch(items));
    }

    // A node, even an empty one, takes at least one page.
    level.first().map_or(0, |l| l.1)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Db, Error, Pages};
    use crate::faults::common::TempDir;
    use crate::page;

    #[test]
    fn allocation_uses_first_contiguous_free_run_then_appends() {
        let mut pages = Pages {
            avail: BTreeSet::from([3, 4, 5, 6, 7, 9, 12, 13, 18]),
            pending: BTreeSet::new(),
            pgid: 100,
            writes: Vec::new(),
        };

        assert_eq!(pages.alloc(3), 3);
        assert_eq!(pages.alloc(1), 6);
        // No free run has three pages, so the transaction appends pages.
        assert_eq!(pages.alloc(3), 100);
        assert_eq!(pages.alloc(2), 12);
        assert_eq!(pages.alloc(1), 7);
        assert_eq!(pages.avail, BTreeSet::from([9, 18]));
        assert_eq!(pages.pgid, 103);
    }

    #[test]
    fn release_marks_ranges_pending_and_rejects_double_free() {
        let mut pages = Pages {
            avail: BTreeSet::from([3, 4, 5]),
            pending: BTreeSet::new(),
            pgid: 10,
            writes: Vec::new(),
        };

        assert!(pages.release(20, 3).is_ok());
        assert_eq!(pages.pending, BTreeSet::from([20, 21, 22]));
        assert!(matches!(
            pages.release(4, 1),
            Err(Error::Corrupt("page freed twice"))
        ));
        assert!(matches!(
            pages.release(21, 1),
            Err(Error::Corrupt("page freed twice"))
        ));
        assert_eq!(pages.pending, BTreeSet::from([20, 21, 22]));
    }

    #[test]
    fn committed_pending_pages_join_adjacent_free_pages() {
        let mut pages = Pages {
            avail: BTreeSet::from([3, 5]),
            pending: BTreeSet::new(),
            pgid: 10,
            writes: Vec::new(),
        };
        assert!(pages.release(4, 1).is_ok());

        let mut next = Pages {
            avail: &pages.avail | &pages.pending,
            pending: BTreeSet::new(),
            pgid: pages.pgid,
            writes: Vec::new(),
        };
        assert_eq!(next.alloc(3), 3);
        assert!(next.avail.is_empty());
    }

    #[test]
    fn freelist_rejects_reserved_duplicate_out_of_range_and_self_pages() {
        let dir = TempDir::new("freelist-validation");
        let mut db = Db::open(dir.file("db"), 0o600, None).unwrap();
        let mut tx = db.begin().unwrap();
        tx.create_bucket_if_not_exists(b"b").unwrap();
        tx.commit().unwrap();

        let id = db.meta.freelist;
        let page_size = db.page_size();
        let cases = [vec![0], vec![1], vec![db.meta.pgid], vec![id], vec![2, 2]];
        for ids in cases {
            let mut data = vec![0; page_size];
            page::put_header(&mut data, id, page::FREELIST, ids.len() as u16, 0);
            for (i, page_id) in ids.iter().enumerate() {
                page::put(&mut data, page::HEADER + i * 8, &page_id.to_le_bytes());
            }
            db.disk.write(&data, id * page_size as u64).unwrap();
            assert!(matches!(
                db.read_freelist(),
                Err(Error::Corrupt("bad freelist"))
            ));
        }

        let mut data = vec![0; page_size];
        page::put_header(&mut data, id, page::META, 0, 0);
        db.disk.write(&data, id * page_size as u64).unwrap();
        assert!(matches!(
            db.read_freelist(),
            Err(Error::Corrupt("bad freelist"))
        ));
    }

    #[test]
    fn exhausted_transaction_id_leaves_the_database_readable() {
        let dir = TempDir::new("transaction-id");
        let path = dir.file("db");
        let mut db = Db::open(&path, 0o600, None).unwrap();
        db.meta.txid = u64::MAX - 2;

        let mut tx = db.begin().unwrap();
        tx.create_bucket_if_not_exists(b"first").unwrap();
        tx.commit().unwrap();

        db.disk.log.clear();
        let mut tx = db.begin().unwrap();
        tx.create_bucket_if_not_exists(b"second").unwrap();
        assert!(matches!(
            tx.commit(),
            Err(Error::Corrupt("transaction ID exhausted"))
        ));
        assert!(db.disk.log.is_empty());
        drop(db);

        let mut db = Db::open(&path, 0o600, None).unwrap();
        assert_eq!(db.begin().unwrap().buckets().unwrap(), [b"first".to_vec()]);
    }
}
