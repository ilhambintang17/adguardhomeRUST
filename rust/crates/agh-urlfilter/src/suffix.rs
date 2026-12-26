//! Public suffix lookup with the data pinned by the Go oracle.

use agh_base::netip::Addr;

const LABELS: &[u8] = include_bytes!("suffix_data/text");
const NODES: &[u8] = include_bytes!("suffix_data/nodes");
const CHILDREN: &[u8] = include_bytes!("suffix_data/children");
const TLD_COUNT: usize = 1450;
const INDEX_MASK: usize = (1 << 14) - 1;

pub(crate) fn public_suffix(domain: &[u8]) -> (&[u8], bool) {
    if Addr::try_parse(domain).is_some() {
        return (domain, false);
    }

    let mut remaining = domain;
    let mut suffix = domain.len();
    let mut icann = false;
    let mut icann_node = false;
    let mut wildcard = false;
    let mut low = 0;
    let mut high = TLD_COUNT;
    loop {
        let dot = remaining.iter().rposition(|&b| b == b'.');
        let label_start = dot.map_or(0, |p| p + 1);
        if wildcard {
            icann = icann_node;
            suffix = label_start;
        }

        let Some(node) = find(&remaining[label_start..], low, high) else {
            break;
        };
        let child_index = ((node >> 23) & 1023) as usize;
        let info = child(child_index);
        icann_node = (node >> 22) & 1 == 1;
        low = info & INDEX_MASK;
        high = (info >> 14) & INDEX_MASK;

        match (info >> 28) & 3 {
            0 => suffix = label_start,
            1 => {
                suffix = remaining.len() + 1;
                break;
            }
            _ => {}
        }

        wildcard = (info >> 30) & 1 == 1;
        if !wildcard {
            icann = icann_node;
        }
        match dot {
            Some(dot) => remaining = &remaining[..dot],
            None => break,
        }
    }

    if suffix >= domain.len() {
        suffix = domain.iter().rposition(|&b| b == b'.').map_or(0, |i| i + 1);
    }

    (&domain[suffix..], icann)
}

fn find(label: &[u8], mut low: usize, mut high: usize) -> Option<u64> {
    while low < high {
        let mid = low + (high - low) / 2;
        let node = node(mid);
        let len = (node & 63) as usize;
        let start = ((node >> 6) & 65535) as usize;
        match LABELS[start..start + len].cmp(label) {
            std::cmp::Ordering::Less => low = mid + 1,
            std::cmp::Ordering::Equal => return Some(node),
            std::cmp::Ordering::Greater => high = mid,
        }
    }

    None
}

fn node(index: usize) -> u64 {
    let i = index * 5;
    u64::from_be_bytes([
        0,
        0,
        0,
        NODES[i],
        NODES[i + 1],
        NODES[i + 2],
        NODES[i + 3],
        NODES[i + 4],
    ])
}

fn child(index: usize) -> usize {
    let i = index * 4;
    u32::from_be_bytes([
        CHILDREN[i],
        CHILDREN[i + 1],
        CHILDREN[i + 2],
        CHILDREN[i + 3],
    ]) as usize
}
