//! Reading of values and tokens from a stream.

use std::borrow::Cow;
use std::io::{self, Read};

use crate::error::Error;
use crate::reader::{Decode, decode_valid};
use crate::scan::{self, Fail, MAX_DEPTH, Outer, Res, Source};
use crate::text::unquote;

/// One token of JSON text.  Commas and colons are skipped.
#[derive(Clone, Debug, PartialEq)]
pub enum Token<'a> {
    Null,
    Bool(bool),
    /// The text of a number, as with `json.Decoder.UseNumber`.
    Number(&'a str),
    String(Cow<'a, str>),
    /// One of `{`, `}`, `[`, and `]`.
    Delim(char),
}

/// Reads JSON values from a stream, like `json.Decoder`.
pub struct Decoder<R> {
    input: Input<R>,
    /// Position after the last token or value.
    pos: usize,
    /// Containers that were opened with tokens.
    stack: Vec<Container>,
    /// The error that ended the decoding.
    err: Option<Error>,
}

/// An object or array that isn't closed yet.
struct Container {
    is_object: bool,
    /// Number of values in it.  Names count too.
    len: usize,
}

impl Container {
    /// Returns true if the next value is the name of a member.
    fn needs_name(&self) -> bool {
        self.is_object && self.len.is_multiple_of(2)
    }

    /// Returns true if the next value belongs to a name.
    fn needs_value(&self) -> bool {
        self.is_object && !self.len.is_multiple_of(2)
    }

    /// Place of a character that ends the container in a wrong way.
    fn mismatch(&self) -> &'static str {
        match self.len {
            0 => scan::AT_VALUE,
            _ if self.is_object => scan::AFTER_MEMBER,
            _ => scan::AFTER_ELEM,
        }
    }
}

/// Buffered input.
///
/// The sizes of the reads are the same as in Go, because a character that is
/// split between two reads changes some messages.
struct Input<R> {
    reader: R,
    buf: Vec<u8>,
    /// End of the last token or value.  The data after it stays in the buffer.
    keep: usize,
    /// Start and capacity of the buffer that Go would have.
    go_start: usize,
    go_cap: usize,
    /// Number of bytes that were dropped from the start of `buf`.
    dropped: usize,
}

impl<R: Read> Source for Input<R> {
    fn buf(&self) -> &[u8] {
        &self.buf
    }

    fn more(&mut self) -> io::Result<bool> {
        const MAX_BUFFER: usize = 4 << 10;

        if self.go_cap == 0 {
            self.go_cap = 64;
        }

        let unused = self.keep - self.go_start;
        let len = self.buf.len() - self.go_start;
        let grow = self.go_cap <= MAX_BUFFER / 2 && self.go_cap < (self.dropped + self.keep) / 2
            || unused == 0 && len >= 3 * self.go_cap / 4;
        self.go_start = self.keep;
        if grow {
            self.go_cap *= 2;
        }

        let start = self.buf.len();
        self.buf.resize(self.go_start + self.go_cap, 0);
        let res = loop {
            match self.reader.read(&mut self.buf[start..]) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                res => break res,
            }
        };
        self.buf.truncate(start + *res.as_ref().unwrap_or(&0));

        res.map(|n| n > 0)
    }
}

impl<R: Read> Decoder<R> {
    /// Returns a decoder that reads from `reader`.
    pub fn new(reader: R) -> Self {
        Self {
            input: Input {
                reader,
                buf: Vec::new(),
                keep: 0,
                go_start: 0,
                go_cap: 0,
                dropped: 0,
            },
            pos: 0,
            stack: Vec::new(),
            err: None,
        }
    }

    /// Reads the next value and decodes it into `v`.  Data after it isn't
    /// checked.  When the types don't match, `v` holds the other members, and
    /// the decoder can go on.  Any other error is final.
    pub fn decode<T: Decode>(&mut self, v: &mut T) -> Result<(), Error> {
        if let Some(err) = &self.err {
            return Err(err.clone());
        }

        match self.read_value() {
            Ok(start) => decode_valid(&self.input.buf[start..self.pos], v),
            Err(fail) => {
                let err = match fail {
                    // An error at the very start is reported as is.
                    Fail::Eof if self.at_end() => Error::Eof,
                    fail => fail.into(),
                };
                self.err = Some(err.clone());

                Err(err)
            }
        }
    }

    /// Reads the next token.  Returns [`Error::Eof`] if there are none.
    pub fn token(&mut self) -> Result<Token<'_>, Error> {
        if let Some(err) = &self.err {
            return Err(err.clone());
        }

        let start = match self.read_token() {
            Ok(start) => start,
            // Separators at the end don't count as a part of a value.
            Err(Fail::Eof) if self.only_separators_left() => return Err(Error::Eof),
            Err(fail) => return Err(fail.into()),
        };

        let raw = &self.input.buf[start..self.pos];

        Ok(match raw[0] {
            b'n' => Token::Null,
            b't' => Token::Bool(true),
            b'f' => Token::Bool(false),
            b'"' => Token::String(unquote(raw)),
            b @ (b'{' | b'}' | b'[' | b']') => Token::Delim(char::from(b)),
            _ => Token::Number(std::str::from_utf8(raw).unwrap_or_default()),
        })
    }

    /// Returns true if only spaces are left outside of any container.
    fn at_end(&self) -> bool {
        self.stack.is_empty() && self.rest().iter().all(|&b| scan::is_space(b))
    }

    fn only_separators_left(&self) -> bool {
        self.rest()
            .iter()
            .all(|&b| scan::is_space(b) || matches!(b, b',' | b':'))
    }

    fn rest(&self) -> &[u8] {
        &self.input.buf[self.pos..]
    }

    /// Goes to the start of the next token and checks the separator before it.
    fn next(&mut self) -> Res<(usize, u8)> {
        // The previous value isn't needed anymore.
        self.input.keep = self.pos;
        if self.input.go_start > 4 << 10 {
            let n = self.input.go_start;
            self.input.buf.drain(..n);
            self.input.dropped += n;
            self.input.keep -= n;
            self.input.go_start = 0;
            self.pos -= n;
        }

        let (first, b) = scan::skip_space(&mut self.input, self.pos)?;
        let mut separator = 0;
        let mut next = Ok((first, b));
        if matches!(b, b':' | b',') {
            separator = b;
            next = scan::skip_space(&mut self.input, first + 1);
        }

        // At the end of the input, Go checks the separator as if a string
        // followed.
        let next_byte = next.as_ref().map_or(b'"', |&(_, b)| b);
        let (want, place) = self.separator(next_byte);
        if separator == want {
            next
        } else {
            Err(Fail::char_at(&self.input.buf, first, place))
        }
    }

    /// Returns the separator that must stand before `next`, or 0, and the place
    /// to report when it doesn't.
    fn separator(&self, next: u8) -> (u8, &'static str) {
        match self.stack.last() {
            Some(c) if c.needs_value() => (b':', scan::AFTER_NAME),
            Some(c) if c.len > 0 && !matches!(next, b'}' | b']') => (b',', c.mismatch()),
            _ => (0, scan::AT_VALUE),
        }
    }

    /// Reads a complete value and returns its start.
    fn read_value(&mut self) -> Res<usize> {
        let (start, b) = self.next()?;
        let outer = Outer {
            depth: self.stack.len(),
            mismatch: self.stack.last().map(|c| {
                let close = if c.is_object { b']' } else { b'}' };

                (close, c.mismatch())
            }),
        };
        let end = scan::value(&mut self.input, start, outer)?;
        self.count(b)?;
        self.pos = end;

        Ok(start)
    }

    /// Reads a token and returns its start.
    fn read_token(&mut self) -> Res<usize> {
        let (start, b) = self.next()?;
        let s = &mut self.input;
        let end = match b {
            b'n' => scan::literal(s, start, "null")?,
            b't' => scan::literal(s, start, "true")?,
            b'f' => scan::literal(s, start, "false")?,
            b'"' => scan::string(s, start)?,
            b'-' | b'0'..=b'9' => scan::number(s, start)?,
            b'{' | b'[' | b'}' | b']' => start + 1,
            _ => return Err(Fail::char_at(&s.buf, start, scan::AT_VALUE)),
        };

        match b {
            b'{' | b'[' => {
                self.check_not_name(b)?;
                if self.stack.len() == MAX_DEPTH {
                    return Err(Fail::Syntax("exceeded max depth".to_owned()));
                }
                self.count(b)?;
                self.stack.push(Container {
                    is_object: b == b'{',
                    len: 0,
                });
            }
            b'}' | b']' => match self.stack.last() {
                Some(c) if c.is_object == (b == b'}') => {
                    if c.needs_value() {
                        return Err(Fail::Syntax("missing value after object key".to_owned()));
                    }
                    self.stack.pop();
                }
                c => {
                    let place = c.map_or(scan::AT_VALUE, Container::mismatch);

                    return Err(Fail::char_at(&self.input.buf, start, place));
                }
            },
            _ => self.count(b)?,
        }
        self.pos = end;

        Ok(start)
    }

    fn check_not_name(&self, first: u8) -> Res<()> {
        if first != b'"' && self.stack.last().is_some_and(Container::needs_name) {
            return Err(Fail::Syntax(
                "object member name must be a string".to_owned(),
            ));
        }

        Ok(())
    }

    /// Counts a value that starts with `first` in its container.
    fn count(&mut self, first: u8) -> Res<()> {
        self.check_not_name(first)?;
        if let Some(c) = self.stack.last_mut() {
            c.len += 1;
        }

        Ok(())
    }
}

impl From<Fail> for Error {
    fn from(fail: Fail) -> Self {
        match fail {
            Fail::Eof => Self::UnexpectedEof,
            Fail::Syntax(msg) => Self::syntax(msg),
            Fail::Read(err) => Self::Read(err.into()),
        }
    }
}
