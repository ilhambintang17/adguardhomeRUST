//! The input as UTF-8, `reader.go`.
//!
//! Go decodes the input piece by piece as the scanner asks for characters.
//! Which characters a piece holds decides when a bad one is reported and where
//! Go's buffer starts, which its test for a byte order mark looks at.  This
//! port keeps the whole decoded text instead of a window, so it never moves it.

/// The bytes of one read, `input_raw_buffer_size`.
const RAW: usize = 512;

#[derive(Clone, Copy)]
enum Encoding {
    Utf8,
    Utf16 { big: bool },
}

pub(super) struct Reader {
    input: Vec<u8>,
    /// The input bytes of Go's raw buffer are `raw_start..raw_end`, and `next`
    /// is the first of them that isn't decoded.
    raw_start: usize,
    next: usize,
    raw_end: usize,
    eof: bool,
    encoding: Option<Encoding>,
    /// Everything decoded so far, with the zeros that mark the end.
    pub text: Vec<u8>,
    /// The position in `text` of the first byte of Go's buffer.
    pub buffer: usize,
    /// Characters of Go's buffer that the scanner hasn't passed.
    pub unread: i64,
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

impl Reader {
    pub fn new(input: &[u8]) -> Self {
        // The composer of Go reads an empty input as a line break.
        let input = if input.is_empty() { b"\n" } else { input };

        Self {
            input: input.to_vec(),
            raw_start: 0,
            next: 0,
            raw_end: 0,
            eof: false,
            encoding: None,
            text: Vec::with_capacity(input.len() + 1),
            buffer: 0,
            unread: 0,
        }
    }

    /// `updateRawBuffer`.
    fn update_raw(&mut self) {
        if (self.raw_start == self.next && self.raw_end - self.raw_start == RAW) || self.eof {
            return;
        }
        self.raw_start = self.next;
        // The end of the input shows only on the read after the last byte.
        if self.raw_end == self.input.len() {
            self.eof = true;
        } else {
            self.raw_end = self.input.len().min(self.raw_start + RAW);
        }
    }

    /// `determineEncoding`.
    fn determine_encoding(&mut self) -> Encoding {
        while !self.eof && self.raw_end - self.next < 3 {
            self.update_raw();
        }
        let head = self.input.get(self.next..self.raw_end).unwrap_or_default();
        let (encoding, skip) = if head.starts_with(b"\xff\xfe") {
            (Encoding::Utf16 { big: false }, 2)
        } else if head.starts_with(b"\xfe\xff") {
            (Encoding::Utf16 { big: true }, 2)
        } else if head.starts_with(b"\xef\xbb\xbf") {
            (Encoding::Utf8, 3)
        } else {
            (Encoding::Utf8, 0)
        };
        self.next += skip;
        self.encoding = Some(encoding);

        encoding
    }

    /// `updateBuffer`: makes `length` characters available from `pos`.
    pub fn update(&mut self, pos: usize, length: usize) -> Result<(), String> {
        let length = i64::try_from(length).unwrap_or(i64::MAX);
        if self.unread >= length {
            return Ok(());
        }
        let encoding = match self.encoding {
            Some(encoding) => encoding,
            None => self.determine_encoding(),
        };
        // Go moves what is unread to the start of its buffer.
        self.buffer = pos;

        let mut first = true;
        while self.unread < length {
            if !first || self.next == self.raw_end {
                self.update_raw();
            }
            first = false;
            while self.next != self.raw_end {
                let rest = self.input.get(self.next..self.raw_end).unwrap_or_default();
                let decoded = match encoding {
                    Encoding::Utf8 => utf8(rest),
                    Encoding::Utf16 { big } => utf16(rest, big),
                };
                let (c, width) = match decoded {
                    Ok(decoded) => decoded,
                    // The rest of the character is in the next read.
                    Err(message) if message.starts_with("incomplete") && !self.eof => break,
                    Err(message) => return Err(message),
                };
                let Some(ch) = char::from_u32(c).filter(|_| allowed(c)) else {
                    return Err(format!("control characters are not allowed (value: {c})"));
                };
                self.text
                    .extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                self.next += width;
                self.unread += 1;
            }
            if self.eof {
                self.text.push(0);
                self.unread += 1;

                break;
            }
        }

        Ok(())
    }
}
