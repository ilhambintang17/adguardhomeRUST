//! Port of `encoding/pem.Decode` from Go.

/// One decoded PEM block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub kind: String,
    pub bytes: Vec<u8>,
    /// Whether the block has one or more PEM headers.
    pub has_headers: bool,
}

fn find(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len()).position(|w| w == needle)
}

fn rfind(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len()).rposition(|w| w == needle)
}

/// Returns the line without the end of line and trailing blanks, the rest and
/// the number of consumed bytes.
fn get_line(data: &[u8]) -> (&[u8], &[u8], usize) {
    let (mut end, next) = match data.iter().position(|&b| b == b'\n') {
        Some(i) if i > 0 && data[i - 1] == b'\r' => (i - 1, i + 1),
        Some(i) => (i, i + 1),
        None => (data.len(), data.len()),
    };
    while end > 0 && matches!(data[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    (&data[..end], &data[next..], next)
}

/// Standard base64 as Go's `base64.StdEncoding` decodes it: `\r` and `\n` are
/// skipped, padding is required, trailing bits are not checked.
fn base64_decode(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 4 * 3);
    let mut quad = [0u32; 4];
    let (mut n, mut pad, mut done) = (0, 0, false);
    for &b in data.iter().filter(|&&b| b != b'\r' && b != b'\n') {
        if done {
            return None;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' if n >= 2 => {
                pad += 1;
                0
            }
            _ => return None,
        };
        if pad > 0 && b != b'=' {
            return None;
        }
        quad[n] = u32::from(v);
        n += 1;
        if n == 4 {
            let word = quad[0] << 18 | quad[1] << 12 | quad[2] << 6 | quad[3];
            out.extend_from_slice(&word.to_be_bytes()[1..4 - pad]);
            done = pad > 0;
            n = 0;
        }
    }
    (n == 0).then_some(out)
}

/// Finds the next PEM block and returns it with the remainder of the input.
#[must_use]
pub fn decode(data: &[u8]) -> Option<(Block, &[u8])> {
    const START: &[u8] = b"\n-----BEGIN ";
    const END: &[u8] = b"\n-----END ";
    const DASHES: &[u8] = b"-----";

    let mut rest = data;
    let mut end_trailer: isize = 0;
    loop {
        let skip = usize::try_from(end_trailer).ok()?;
        rest = rest.get(skip..)?;
        let end_index = find(rest, END)?;
        let mut trailer = end_index + END.len();
        end_trailer = trailer as isize;
        let Some(begin) = rfind(&rest[..end_index], &START[1..]) else {
            continue;
        };
        if begin > 0 && rest[begin - 1] != b'\n' {
            continue;
        }
        let skipped = begin + START.len() - 1;
        rest = &rest[skipped..];
        let mut end_index = end_index as isize - skipped as isize;
        end_trailer = trailer as isize - skipped as isize;

        let (type_line, next, consumed) = get_line(rest);
        rest = next;
        end_index -= consumed as isize;
        end_trailer -= consumed as isize;
        let Some(kind) = type_line.strip_suffix(DASHES) else {
            continue;
        };

        let mut has_headers = false;
        loop {
            if rest.is_empty() {
                return None;
            }
            let (line, next, consumed) = get_line(rest);
            if !line.contains(&b':') {
                break;
            }
            has_headers = true;
            rest = next;
            end_index -= consumed as isize;
            end_trailer -= consumed as isize;
        }
        if has_headers && end_index < 0 {
            continue;
        }

        trailer = usize::try_from(end_trailer).ok()?;
        let tail = rest.get(trailer..)?;
        let len = kind.len() + DASHES.len();
        if tail.len() < len {
            continue;
        }
        let (tail, after) = tail.split_at(len);
        if !tail.starts_with(kind) || !tail.ends_with(DASHES) || !get_line(after).0.is_empty() {
            continue;
        }

        let mut bytes = Vec::new();
        if let Ok(end) = usize::try_from(end_index)
            && end > 0
        {
            let body: Vec<u8> = rest[..end]
                .iter()
                .copied()
                .filter(|&b| b != b' ' && b != b'\t')
                .collect();
            let Some(decoded) = base64_decode(&body) else {
                continue;
            };
            bytes = decoded;
        }

        let at = usize::try_from(end_index + END.len() as isize - 1).ok()?;
        let (_, after, _) = get_line(rest.get(at..)?);
        let kind = String::from_utf8_lossy(kind).into_owned();
        return Some((
            Block {
                kind,
                bytes,
                has_headers,
            },
            after,
        ));
    }
}

/// All blocks of the input in order.
pub fn blocks(mut data: &[u8]) -> impl Iterator<Item = Block> + '_ {
    std::iter::from_fn(move || {
        let (block, rest) = decode(data)?;
        data = rest;
        Some(block)
    })
}
