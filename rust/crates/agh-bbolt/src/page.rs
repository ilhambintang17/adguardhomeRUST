//! The pages of the file, see `internal/common` of bbolt.  All numbers are in
//! the byte order of the machine, which is little-endian on the targets.

use crate::{Error, Result};

pub(crate) const HEADER: usize = 16;
const ELEMENT: usize = 16;

const BRANCH: u16 = 0x01;
const LEAF: u16 = 0x02;
pub(crate) const META: u16 = 0x04;
pub(crate) const FREELIST: u16 = 0x10;

/// The flag of a leaf value that is a bucket.
pub(crate) const BUCKET: u32 = 0x01;

#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub(crate) flags: u32,
    pub(crate) key: Vec<u8>,
    pub(crate) value: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(crate) struct Branch {
    pub(crate) key: Vec<u8>,
    pub(crate) child: Child,
}

/// A page of a tree, in the file or changed by the transaction.
#[derive(Debug, Clone)]
pub(crate) enum Child {
    Disk(u64),
    Mem(Box<Node>),
}

#[derive(Debug, Clone)]
pub(crate) enum Node {
    Leaf(Vec<Entry>),
    Branch(Vec<Branch>),
}

impl Node {
    pub(crate) fn empty() -> Self {
        Self::Leaf(Vec::new())
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Leaf(e) => e.len(),
            Self::Branch(e) => e.len(),
        }
    }

    /// The bytes that the node takes in a page.
    pub(crate) fn size(&self) -> usize {
        HEADER
            + match self {
                Self::Leaf(e) => e.iter().map(Item::size).sum::<usize>(),
                Self::Branch(e) => e.iter().map(Item::size).sum(),
            }
    }
}

/// What a page holds in one place.
pub(crate) trait Item {
    fn size(&self) -> usize;
}

impl Item for Entry {
    fn size(&self) -> usize {
        ELEMENT + self.key.len() + self.value.len()
    }
}

impl Item for Branch {
    fn size(&self) -> usize {
        ELEMENT + self.key.len()
    }
}

/// How many of the items each page takes, like `splitIndex` of bbolt.
pub(crate) fn split<T: Item>(items: &[T], page_size: usize) -> Vec<usize> {
    let mut pages = Vec::new();
    let mut rest = items;
    while rest.len() > 4 && HEADER + rest.iter().map(Item::size).sum::<usize>() >= page_size {
        let (mut size, mut at) = (HEADER, 0);
        for (i, item) in rest.iter().enumerate().take(rest.len() - 2) {
            at = i;
            if i >= 2 && size + item.size() > page_size / 2 {
                break;
            }
            size += item.size();
        }
        pages.push(at);
        rest = &rest[at..];
    }
    pages.push(rest.len());

    pages
}

pub(crate) fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(array(b, at))
}

pub(crate) fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(array(b, at))
}

pub(crate) fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(array(b, at))
}

/// The callers have checked that the bytes are there.
fn array<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut a = [0; N];
    a.copy_from_slice(&b[at..at + N]);

    a
}

pub(crate) fn put(b: &mut [u8], at: usize, v: &[u8]) {
    b[at..at + v.len()].copy_from_slice(v);
}

pub(crate) fn put_header(b: &mut [u8], id: u64, flags: u16, count: u16, overflow: u32) {
    put(b, 0, &id.to_le_bytes());
    put(b, 8, &flags.to_le_bytes());
    put(b, 10, &count.to_le_bytes());
    put(b, 12, &overflow.to_le_bytes());
}

/// The header and element descriptors of a page.
pub(crate) fn element_table_len(data: &[u8]) -> Result<usize> {
    const BAD: Error = Error::Corrupt("element out of its page");

    if data.len() < HEADER {
        return Err(Error::Corrupt("short page"));
    }
    let count = usize::from(u16_at(data, 10));
    HEADER
        .checked_add(count.checked_mul(ELEMENT).ok_or(BAD)?)
        .ok_or(BAD)
}

/// The shortest prefix containing all bytes needed to parse this page.
///
/// `data` must already contain the complete element table.  The returned
/// length is also at least the sum of key and value sizes because `parse`
/// rejects a page whose elements claim more data than its span.
pub(crate) fn required_len(data: &[u8]) -> Result<usize> {
    const BAD: Error = Error::Corrupt("element out of its page");

    let table_len = element_table_len(data)?;
    if table_len > data.len() {
        return Err(BAD);
    }

    let (flags, count) = (u16_at(data, 8), usize::from(u16_at(data, 10)));
    let (mut end, mut total) = (table_len, 0usize);
    let mut include = |from: usize, len: u32| -> Result<()> {
        let len = usize::try_from(len).map_err(|_| BAD)?;
        end = end.max(from.checked_add(len).ok_or(BAD)?);
        total = total.checked_add(len).ok_or(BAD)?;

        Ok(())
    };

    match flags {
        LEAF => {
            for i in 0..count {
                let at = HEADER + i * ELEMENT;
                let from = at.checked_add(u32_at(data, at + 4) as usize).ok_or(BAD)?;
                let key_len = u32_at(data, at + 8);
                include(from, key_len)?;
                let after = from
                    .checked_add(usize::try_from(key_len).map_err(|_| BAD)?)
                    .ok_or(BAD)?;
                include(after, u32_at(data, at + 12))?;
            }
        }
        BRANCH if count > 0 => {
            for i in 0..count {
                let at = HEADER + i * ELEMENT;
                let from = at.checked_add(u32_at(data, at) as usize).ok_or(BAD)?;
                include(from, u32_at(data, at + 4))?;
            }
        }
        _ => return Err(Error::Corrupt("unexpected page type")),
    }

    Ok(end.max(total))
}

/// Reads a branch or leaf page.
pub(crate) fn parse(data: &[u8]) -> Result<Node> {
    const BAD: Error = Error::Corrupt("element out of its page");

    if data.len() < HEADER {
        return Err(Error::Corrupt("short page"));
    }
    let (flags, count) = (u16_at(data, 8), usize::from(u16_at(data, 10)));
    if HEADER + count * ELEMENT > data.len() {
        return Err(BAD);
    }
    // Elements of a real page do not overlap.
    let mut total = 0usize;
    let mut bytes = |from: usize, len: u32| {
        let len = len as usize;
        let to = from.checked_add(len).filter(|&to| to <= data.len());
        total = total.checked_add(len).ok_or(BAD)?;
        match to {
            Some(to) if total <= data.len() => Ok(data[from..to].to_vec()),
            _ => Err(BAD),
        }
    };
    let elements = (0..count).map(|i| HEADER + i * ELEMENT);

    match flags {
        LEAF => elements
            .map(|at| {
                let from = at.checked_add(u32_at(data, at + 4) as usize).ok_or(BAD)?;
                let ksize = u32_at(data, at + 8);
                let key = bytes(from, ksize)?;
                let after = from.checked_add(ksize as usize).ok_or(BAD)?;
                let value = bytes(after, u32_at(data, at + 12))?;

                Ok(Entry {
                    flags: u32_at(data, at),
                    key,
                    value,
                })
            })
            .collect::<Result<_>>()
            .map(Node::Leaf),
        BRANCH if count > 0 => elements
            .map(|at| {
                let from = at.checked_add(u32_at(data, at) as usize).ok_or(BAD)?;

                Ok(Branch {
                    key: bytes(from, u32_at(data, at + 4))?,
                    child: Child::Disk(u64_at(data, at + 8)),
                })
            })
            .collect::<Result<_>>()
            .map(Node::Branch),
        _ => Err(Error::Corrupt("unexpected page type")),
    }
}

/// Writes a leaf into `b`, which has room for it.
pub(crate) fn write_leaf(b: &mut [u8], id: u64, overflow: u32, entries: &[Entry]) {
    // The split keeps the number of elements of a page far below the limit.
    put_header(b, id, LEAF, entries.len() as u16, overflow);
    let mut data = HEADER + entries.len() * ELEMENT;
    for (i, e) in entries.iter().enumerate() {
        let at = HEADER + i * ELEMENT;
        put(b, at, &e.flags.to_le_bytes());
        put(b, at + 4, &((data - at) as u32).to_le_bytes());
        put(b, at + 8, &(e.key.len() as u32).to_le_bytes());
        put(b, at + 12, &(e.value.len() as u32).to_le_bytes());
        put(b, data, &e.key);
        data += e.key.len();
        put(b, data, &e.value);
        data += e.value.len();
    }
}

/// Writes a branch of pages that are all in the file.
pub(crate) fn write_branch(b: &mut [u8], id: u64, overflow: u32, items: &[(Vec<u8>, u64)]) {
    put_header(b, id, BRANCH, items.len() as u16, overflow);
    let mut data = HEADER + items.len() * ELEMENT;
    for (i, (key, child)) in items.iter().enumerate() {
        let at = HEADER + i * ELEMENT;
        put(b, at, &((data - at) as u32).to_le_bytes());
        put(b, at + 4, &(key.len() as u32).to_le_bytes());
        put(b, at + 8, &child.to_le_bytes());
        put(b, data, key);
        data += key.len();
    }
}
