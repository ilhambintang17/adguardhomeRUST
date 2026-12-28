//! The pages of the file, see `internal/common` of bbolt.  All numbers are in
//! the byte order of the machine, which is little-endian on the targets.

use std::ops::Range;
use std::sync::Arc;

use crate::{Error, Result};

pub(crate) const HEADER: usize = 16;
pub(crate) const ELEMENT: usize = 16;

pub(crate) const BRANCH: u16 = 0x01;
pub(crate) const LEAF: u16 = 0x02;
pub(crate) const META: u16 = 0x04;
pub(crate) const FREELIST: u16 = 0x10;

/// The flag of a leaf value that is a bucket.
pub(crate) const BUCKET: u32 = 0x01;

#[derive(Debug, Clone)]
pub(crate) enum Bytes {
    Owned(Vec<u8>),
    Shared {
        data: Arc<[u8]>,
        range: Range<usize>,
    },
}

impl Bytes {
    pub(crate) fn owned(data: Vec<u8>) -> Self {
        Self::Owned(data)
    }

    pub(crate) fn shared(data: Arc<[u8]>, range: Range<usize>) -> Result<Self> {
        if range.start > range.end || range.end > data.len() {
            return Err(Error::Corrupt("element out of its page"));
        }

        Ok(Self::Shared { data, range })
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned(data) => data,
            Self::Shared { data, range } => &data[range.clone()],
        }
    }

    pub(crate) fn to_vec(&self) -> Vec<u8> {
        self.as_slice().to_vec()
    }

    pub(crate) fn len(&self) -> usize {
        self.as_slice().len()
    }
}

impl From<Vec<u8>> for Bytes {
    fn from(data: Vec<u8>) -> Self {
        Self::Owned(data)
    }
}

impl Default for Bytes {
    fn default() -> Self {
        Self::Owned(Vec::new())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub(crate) flags: u32,
    pub(crate) key: Bytes,
    pub(crate) value: Bytes,
}

#[derive(Debug, Clone)]
pub(crate) struct Branch {
    pub(crate) key: Bytes,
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

/// Reads a branch or leaf page.
pub(crate) fn parse(data: &[u8]) -> Result<Node> {
    let len = u64::try_from(data.len()).map_err(|_| Error::Corrupt("element out of its page"))?;
    let backing: Arc<[u8]> = Arc::from(data);
    parse_ranges(data, len, |ranges| {
        ranges
            .iter()
            .map(|&(from, size)| {
                let end = from
                    .checked_add(size)
                    .filter(|&end| end <= backing.len())
                    .ok_or(Error::Corrupt("element out of its page"))?;
                Bytes::shared(Arc::clone(&backing), from..end)
            })
            .collect()
    })
}

/// Parses page descriptors and returns each key/value as a shared slice.
/// Ranges may overlap. `data` must hold the page header and complete element table.
pub(crate) fn parse_ranges(
    data: &[u8],
    span_len: u64,
    read_ranges: impl FnOnce(&[(usize, usize)]) -> Result<Vec<Bytes>>,
) -> Result<Node> {
    const BAD: Error = Error::Corrupt("element out of its page");

    if data.len() < HEADER {
        return Err(Error::Corrupt("short page"));
    }
    let (flags, count) = (u16_at(data, 8), usize::from(u16_at(data, 10)));
    let table_len = element_table_len(data)?;
    if table_len > data.len() || u64::try_from(table_len).map_err(|_| BAD)? > span_len {
        return Err(BAD);
    }
    let mut requested = Vec::new();
    let mut range = |from: usize, len: u32| {
        let len = usize::try_from(len).map_err(|_| BAD)?;
        let to = from.checked_add(len).ok_or(BAD)?;
        if u64::try_from(to).map_err(|_| BAD)? > span_len {
            return Err(BAD);
        }
        let index = requested.len();
        requested.push((from, len));

        Ok(index)
    };
    enum Descriptor {
        Leaf {
            flags: u32,
            key: usize,
            value: usize,
        },
        Branch {
            key: usize,
            child: u64,
        },
    }
    let mut descriptors = Vec::with_capacity(count);
    let elements = (0..count).map(|i| HEADER + i * ELEMENT);

    if flags == LEAF {
        for at in elements {
            let from = at.checked_add(u32_at(data, at + 4) as usize).ok_or(BAD)?;
            let ksize = u32_at(data, at + 8);
            let key = range(from, ksize)?;
            let after = from.checked_add(ksize as usize).ok_or(BAD)?;
            let value = range(after, u32_at(data, at + 12))?;
            descriptors.push(Descriptor::Leaf {
                flags: u32_at(data, at),
                key,
                value,
            });
        }
    } else if flags == BRANCH && count > 0 {
        for at in elements {
            let from = at.checked_add(u32_at(data, at) as usize).ok_or(BAD)?;
            let key = range(from, u32_at(data, at + 4))?;
            descriptors.push(Descriptor::Branch {
                key,
                child: u64_at(data, at + 8),
            });
        }
    } else {
        return Err(Error::Corrupt("unexpected page type"));
    }

    let values = read_ranges(&requested)?;
    if values.len() != requested.len()
        || values
            .iter()
            .zip(&requested)
            .any(|(value, &(_, len))| value.len() != len)
    {
        return Err(BAD);
    }

    match flags {
        LEAF => descriptors
            .into_iter()
            .map(|descriptor| match descriptor {
                Descriptor::Leaf { flags, key, value } => Ok(Entry {
                    flags,
                    key: values[key].clone(),
                    value: values[value].clone(),
                }),
                Descriptor::Branch { .. } => Err(BAD),
            })
            .collect::<Result<_>>()
            .map(Node::Leaf),
        BRANCH => descriptors
            .into_iter()
            .map(|descriptor| match descriptor {
                Descriptor::Branch { key, child } => Ok(Branch {
                    key: values[key].clone(),
                    child: Child::Disk(child),
                }),
                Descriptor::Leaf { .. } => Err(BAD),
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
        put(b, data, e.key.as_slice());
        data += e.key.len();
        put(b, data, e.value.as_slice());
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
