//! Syntax checks with the messages of Go.

use std::io;

use crate::text::{hex4, invalid_char, invalid_escape};

/// Deepest allowed nesting of objects and arrays.
pub(crate) const MAX_DEPTH: usize = 10_000;

/// Input of the scanner.  Positions stay valid when more data is read.
pub(crate) trait Source {
    /// Returns the bytes read so far.
    fn buf(&self) -> &[u8];

    /// Reads more data and returns false at the end of the input.
    fn more(&mut self) -> io::Result<bool>;
}

/// Input that is already in memory.
pub(crate) struct Slice<'a>(pub &'a [u8]);

impl Source for Slice<'_> {
    fn buf(&self) -> &[u8] {
        self.0
    }

    fn more(&mut self) -> io::Result<bool> {
        Ok(false)
    }
}

/// Reason why the scanner stopped.
#[derive(Debug)]
pub(crate) enum Fail {
    /// The input ended.
    Eof,
    /// The input breaks the grammar.
    Syntax(String),
    /// The reader failed.
    Read(io::Error),
}

impl Fail {
    /// Error about the character at `pos`.
    pub(crate) fn char_at(buf: &[u8], pos: usize, place: &str) -> Self {
        Self::Syntax(invalid_char(buf.get(pos..).unwrap_or_default(), place))
    }
}

pub(crate) type Res<T> = Result<T, Fail>;

/// Message for a closing bracket that doesn't match the container that the
/// caller has opened with separate tokens.
#[derive(Clone, Copy, Default)]
pub(crate) struct Outer {
    pub depth: usize,
    pub mismatch: Option<(u8, &'static str)>,
}

pub(crate) const AT_VALUE: &str = "looking for beginning of value";
pub(crate) const AT_NAME: &str = "looking for beginning of object key string";
pub(crate) const AFTER_NAME: &str = "after object key";
pub(crate) const AFTER_MEMBER: &str = "after object key:value pair";
pub(crate) const AFTER_ELEM: &str = "after array element";

/// Reads more data or fails with the end of the input.
fn need_more<S: Source>(s: &mut S) -> Res<()> {
    match s.more() {
        Ok(true) => Ok(()),
        Ok(false) => Err(Fail::Eof),
        Err(err) => Err(Fail::Read(err)),
    }
}

/// Returns the byte at `pos`, reading more data when needed.
pub(crate) fn byte_at<S: Source>(s: &mut S, pos: usize) -> Res<u8> {
    loop {
        if let Some(&b) = s.buf().get(pos) {
            return Ok(b);
        }

        need_more(s)?;
    }
}

/// Skips whitespace and returns the position and value of the next byte.
pub(crate) fn skip_space<S: Source>(s: &mut S, mut pos: usize) -> Res<(usize, u8)> {
    loop {
        let b = byte_at(s, pos)?;
        if !is_space(b) {
            return Ok((pos, b));
        }

        pos += 1;
    }
}

pub(crate) fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// Checks the literal that starts at `pos`, which holds its first byte.
pub(crate) fn literal<S: Source>(s: &mut S, pos: usize, lit: &str) -> Res<usize> {
    for (i, want) in lit.bytes().enumerate() {
        if byte_at(s, pos + i)? != want {
            let place = format!("in literal {lit} (expecting '{}')", char::from(want));

            return Err(Fail::char_at(s.buf(), pos + i, &place));
        }
    }

    Ok(pos + lit.len())
}

/// Checks the string that starts at `pos` and returns the position after its
/// closing quote.  Invalid UTF-8 and lone surrogates are allowed.
pub(crate) fn string<S: Source>(s: &mut S, mut pos: usize) -> Res<usize> {
    pos += 1;
    loop {
        let buf = s.buf();
        while buf.get(pos).is_some_and(|&b| !STOP[usize::from(b)]) {
            pos += 1;
        }

        match byte_at(s, pos)? {
            b'"' => return Ok(pos + 1),
            b'\\' => pos = escape(s, pos)?,
            b if b < b' ' => return Err(Fail::char_at(s.buf(), pos, "in string")),
            _ => {}
        }
    }
}

/// Bytes that end the fast loop over the contents of a string.
static STOP: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < 0x20 {
        t[i] = true;
        i += 1;
    }
    t[b'"' as usize] = true;
    t[b'\\' as usize] = true;

    t
};

/// Checks the escape sequence at `pos` and returns the position after it.
fn escape<S: Source>(s: &mut S, pos: usize) -> Res<usize> {
    match byte_at(s, pos + 1)? {
        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => return Ok(pos + 2),
        b'u' => {}
        _ => return Err(Fail::Syntax(invalid_escape(&s.buf()[pos..pos + 2]))),
    }

    loop {
        let rest = &s.buf()[pos..];
        // As in Go, a short tail is reported as is, so the text may depend on
        // how the reader splits the input.
        let seq = &rest[..rest.len().min(6)];
        if !seq[2..].iter().all(u8::is_ascii_hexdigit) {
            return Err(Fail::Syntax(invalid_escape(seq)));
        }

        if hex4(&seq[2..]).is_some() {
            return Ok(pos + 6);
        }

        need_more(s)?;
    }
}

/// Checks the number that starts at `pos`.
pub(crate) fn number<S: Source>(s: &mut S, mut pos: usize) -> Res<usize> {
    /// Checks one digit or more.
    fn digits<S: Source>(s: &mut S, pos: usize) -> Res<usize> {
        if !byte_at(s, pos)?.is_ascii_digit() {
            return Err(Fail::char_at(s.buf(), pos, "in numeric literal"));
        }

        skip_digits(s, pos + 1)
    }

    /// Skips digits.  The end of the input also ends the number.
    fn skip_digits<S: Source>(s: &mut S, mut pos: usize) -> Res<usize> {
        while peek(s, pos)?.is_some_and(|b| b.is_ascii_digit()) {
            pos += 1;
        }

        Ok(pos)
    }

    fn peek<S: Source>(s: &mut S, pos: usize) -> Res<Option<u8>> {
        match byte_at(s, pos) {
            Ok(b) => Ok(Some(b)),
            Err(Fail::Eof) => Ok(None),
            Err(err) => Err(err),
        }
    }

    if byte_at(s, pos)? == b'-' {
        pos += 1;
    }

    pos = if byte_at(s, pos)? == b'0' {
        pos + 1
    } else {
        digits(s, pos)?
    };

    if peek(s, pos)? == Some(b'.') {
        pos = digits(s, pos + 1)?;
    }

    if matches!(peek(s, pos)?, Some(b'e' | b'E')) {
        pos += 1;
        if matches!(byte_at(s, pos)?, b'+' | b'-') {
            pos += 1;
        }

        pos = digits(s, pos)?;
    }

    Ok(pos)
}

/// Checks the value that starts at `pos` and returns the position after it.
/// The nesting is tracked without recursion, because the input is untrusted.
pub(crate) fn value<S: Source>(s: &mut S, mut pos: usize, outer: Outer) -> Res<usize> {
    // Holds the closing brackets of the open containers.
    let mut stack: Vec<u8> = Vec::new();

    'value: loop {
        let b = byte_at(s, pos)?;
        pos = match b {
            b'{' | b'[' => {
                if outer.depth + stack.len() == MAX_DEPTH {
                    return Err(Fail::Syntax("exceeded max depth".to_owned()));
                }

                let close = b + 2;
                let next;
                (pos, next) = skip_space(s, pos + 1)?;
                if next == close {
                    pos + 1
                } else {
                    stack.push(close);
                    if close == b'}' {
                        pos = member_name(s, pos)?;
                    }

                    continue 'value;
                }
            }
            b'"' => string(s, pos)?,
            b'-' | b'0'..=b'9' => number(s, pos)?,
            b'n' => literal(s, pos, "null")?,
            b't' => literal(s, pos, "true")?,
            b'f' => literal(s, pos, "false")?,
            _ => {
                let place = match outer.mismatch {
                    Some((close, place)) if close == b => place,
                    _ => AT_VALUE,
                };

                return Err(Fail::char_at(s.buf(), pos, place));
            }
        };

        // A value has ended, so close the containers that end after it.
        while let Some(&close) = stack.last() {
            let next;
            (pos, next) = skip_space(s, pos)?;
            if next == close {
                stack.pop();
                pos += 1;
            } else if next != b',' {
                let place = if close == b'}' {
                    AFTER_MEMBER
                } else {
                    AFTER_ELEM
                };

                return Err(Fail::char_at(s.buf(), pos, place));
            } else {
                (pos, _) = skip_space(s, pos + 1)?;
                if close == b'}' {
                    pos = member_name(s, pos)?;
                }

                continue 'value;
            }
        }

        return Ok(pos);
    }
}

/// Checks the member name at `pos` with its colon and returns the position of
/// the value.
fn member_name<S: Source>(s: &mut S, pos: usize) -> Res<usize> {
    if byte_at(s, pos)? != b'"' {
        return Err(Fail::char_at(s.buf(), pos, AT_NAME));
    }

    let end = string(s, pos)?;
    let (pos, b) = skip_space(s, end)?;
    if b != b':' {
        return Err(Fail::char_at(s.buf(), pos, AFTER_NAME));
    }

    skip_space(s, pos + 1).map(|(pos, _)| pos)
}
