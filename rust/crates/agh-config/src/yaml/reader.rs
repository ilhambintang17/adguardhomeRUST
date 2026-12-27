//! The input as UTF-8, `reader.go`.
//!
//! Go decodes the input in pieces, so a character that it refuses is reported
//! only when the scanner gets near it.  An error found before that wins.

/// The decoded input.
pub(super) struct Input {
    pub text: Vec<u8>,
    pub error: Option<Failure>,
    /// Decoded byte positions at the ends of Go's 512-byte raw-buffer reads.
    pub chunks: Vec<usize>,
}

/// What stopped the reader.
pub(super) struct Failure {
    /// The position in `text` from which the scanner sees the error.
    pub at: usize,
    /// Raw 512-byte buffer whose decode returns this error.
    pub chunk: usize,
    /// Whether the input ends within a character, which Go only learns when
    /// it has used up what it decoded.
    pub at_end: bool,
    pub message: String,
}

fn allowed(c: u32) -> bool {
    matches!(c, 0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x1_0000..=0x10_FFFF)
}

/// Decodes the next character of UTF-8 and returns it with its width.
fn utf8(rest: &[u8]) -> Result<(u32, usize), String> {
    let &[first, ..] = rest else {
        return Ok((0, 0));
    };
    let (width, mut value) = match first {
        0x00..=0x7F => (1, u32::from(first)),
        0xC0..=0xDF => (2, u32::from(first & 0x1F)),
        0xE0..=0xEF => (3, u32::from(first & 0x0F)),
        0xF0..=0xF7 => (4, u32::from(first & 0x07)),
        _ => return Err(format!("invalid leading UTF-8 octet (value: {first})")),
    };
    let Some(tail) = rest.get(1..width) else {
        return Err("incomplete UTF-8 octet sequence".to_owned());
    };
    for &octet in tail {
        if octet & 0xC0 != 0x80 {
            return Err(format!("invalid trailing UTF-8 octet (value: {octet})"));
        }
        value = (value << 6) | u32::from(octet & 0x3F);
    }
    let minimum = [0, 0, 0x80, 0x800, 0x1_0000];
    if minimum.get(width).is_some_and(|&m| value < m) {
        return Err("invalid length of a UTF-8 sequence".to_owned());
    }
    if (0xD800..=0xDFFF).contains(&value) || value > 0x10_FFFF {
        return Err(format!("invalid Unicode character (value: {value})"));
    }

    Ok((value, width))
}

/// Decodes the next character of UTF-16 and returns it with its width.
fn utf16(rest: &[u8], big: bool) -> Result<(u32, usize), String> {
    let unit = |at: usize| -> Option<u32> {
        let &[a, b] = rest.get(at..at + 2)? else {
            return None;
        };
        let pair = [a, b];

        Some(u32::from(if big {
            u16::from_be_bytes(pair)
        } else {
            u16::from_le_bytes(pair)
        }))
    };
    let Some(value) = unit(0) else {
        return Err("incomplete UTF-16 character".to_owned());
    };
    if value & 0xFC00 == 0xDC00 {
        return Err(format!("unexpected low surrogate area (value: {value})"));
    }
    if value & 0xFC00 != 0xD800 {
        return Ok((value, 2));
    }
    let Some(low) = unit(2) else {
        return Err("incomplete UTF-16 surrogate pair".to_owned());
    };
    if low & 0xFC00 != 0xDC00 {
        return Err(format!("expected low surrogate area (value: {low})"));
    }

    Ok((0x1_0000 + ((value & 0x3FF) << 10) + (low & 0x3FF), 4))
}

pub(super) fn decode(input: &[u8]) -> Input {
    let (mut rest, wide) = if let Some(r) = input.strip_prefix(b"\xff\xfe") {
        (r, Some(false))
    } else if let Some(r) = input.strip_prefix(b"\xfe\xff") {
        (r, Some(true))
    } else {
        (input.strip_prefix(b"\xef\xbb\xbf").unwrap_or(input), None)
    };

    let mut raw_pos = input.len() - rest.len();
    let mut text = Vec::with_capacity(rest.len());
    let mut next_boundary = 512;
    let mut chunks = Vec::new();
    while !rest.is_empty() {
        let next = match wide {
            None => utf8(rest),
            Some(big) => utf16(rest, big),
        };
        let next = next.and_then(|(c, width)| match char::from_u32(c) {
            Some(ch) if allowed(c) => Ok((ch, width)),
            _ => Err(format!("control characters are not allowed (value: {c})")),
        });
        match next {
            Ok((ch, width)) => {
                let text_start = text.len();
                let raw_end = raw_pos + width;
                while raw_pos < next_boundary && raw_end > next_boundary {
                    chunks.push(text_start);
                    next_boundary += 512;
                }
                text.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                rest = rest.get(width..).unwrap_or_default();
                raw_pos = raw_end;
                while raw_pos == next_boundary {
                    chunks.push(text.len());
                    next_boundary += 512;
                }
            }
            Err(message) => {
                let at_end = message.starts_with("incomplete");
                let error_raw_pos = if message.starts_with("invalid trailing UTF-8 octet") {
                    rest.iter()
                        .enumerate()
                        .skip(1)
                        .find_map(|(i, &octet)| (octet & 0xC0 != 0x80).then_some(raw_pos + i))
                        .unwrap_or(raw_pos)
                } else {
                    raw_pos
                };
                // Go rejects controls while it fills its initial rune buffer,
                // before the scanner can report an earlier-looking YAML error.
                // Malformed UTF-8 stays latent until the scanner reaches it,
                // which lets an escape or syntax error earlier in the stream win.
                let at = if raw_pos < 512 && message.starts_with("control characters") {
                    0
                } else {
                    text.len()
                };
                return Input {
                    text,
                    error: Some(Failure {
                        at,
                        chunk: error_raw_pos / 512,
                        at_end,
                        message,
                    }),
                    chunks,
                };
            }
        }
    }

    if chunks.last().copied() != Some(text.len()) {
        chunks.push(text.len());
    }
    Input {
        text,
        error: None,
        chunks,
    }
}
