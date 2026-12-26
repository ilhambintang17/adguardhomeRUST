//! Limited reading, and splitting text into lines and fields like Go.

use std::fmt::{self, Display};
use std::io::{self, Read};

use agh_base::bytestring::rune_indices;
use agh_base::{Error, Sentinel};

/// The error of Go's `bufio.Scanner` about a line that is too long.
pub const ERR_TOO_LONG: Sentinel = Sentinel::new("bufio.Scanner: token too long");

/// The length at which a line is too long for Go's `bufio.Scanner`.
const MAX_LINE: usize = 64 * 1024;

/// The error about reading more than the limit of a [`LimitedReader`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LimitError {
    /// The number of bytes that may be read.
    pub limit: u64,
}

impl Display for LimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot read more than {} bytes", self.limit)
    }
}

impl std::error::Error for LimitError {}

/// Counts bytes of a stream against a limit.
///
/// The original fails on the first read *after* the limit is reached, even if
/// the stream has just that many bytes.  This is why there are two steps:
/// [`Limit::remaining`] before a read, and [`Limit::consume`] after it.
#[derive(Clone, Copy, Debug)]
pub struct Limit {
    limit: u64,
    left: u64,
}

impl Limit {
    /// Allows to read `limit` bytes.
    pub const fn new(limit: u64) -> Self {
        Self { limit, left: limit }
    }

    /// Returns how many bytes the next read may return, or an error if there are
    /// none left.
    pub const fn remaining(&self) -> Result<u64, LimitError> {
        if self.left == 0 {
            Err(LimitError { limit: self.limit })
        } else {
            Ok(self.left)
        }
    }

    /// Records that `n` bytes were read.
    pub const fn consume(&mut self, n: u64) {
        self.left = self.left.saturating_sub(n);
    }
}

/// A reader that returns a [`LimitError`] once the limit is reached.
#[derive(Debug)]
pub struct LimitedReader<R> {
    inner: R,
    limit: Limit,
}

impl<R: Read> LimitedReader<R> {
    /// Allows to read `limit` bytes from `inner`.
    pub const fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            limit: Limit::new(limit),
        }
    }
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.limit.remaining().map_err(io::Error::other)?;
        let len = usize::try_from(left).map_or(buf.len(), |left| left.min(buf.len()));
        let n = self.inner.read(&mut buf[..len])?;
        self.limit.consume(n as u64);

        Ok(n)
    }
}

/// Splits data into lines like Go's `bufio.Scanner`: without the line breaks,
/// without an empty last line, and with an error in place of a line that is too
/// long, after which there are no more lines.
pub fn scan_lines(data: &[u8]) -> impl Iterator<Item = Result<&[u8], Error>> {
    let mut rest = data;

    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }

        let end = rest.iter().position(|b| *b == b'\n');
        let line = &rest[..end.unwrap_or(rest.len())];
        if line.len() >= MAX_LINE {
            rest = &[];

            return Some(Err(ERR_TOO_LONG.into()));
        }

        rest = end.map_or(&[], |end| &rest[end + 1..]);

        Some(Ok(line.strip_suffix(b"\r").unwrap_or(line)))
    })
}

/// Splits text at white space, `strings.Fields`.
pub fn fields(s: &[u8]) -> Vec<&[u8]> {
    let mut res = Vec::new();
    let mut start = None;
    for (i, c) in rune_indices(s) {
        match (c.is_whitespace(), start) {
            (false, None) => start = Some(i),
            (true, Some(from)) => {
                res.push(&s[from..i]);
                start = None;
            }
            _ => {}
        }
    }

    res.extend(start.map(|from| &s[from..]));

    res
}

/// Splits text at spaces and removes empty parts and white space around the
/// others, `stringutil.SplitTrimmed`.
pub(crate) fn split_trimmed(s: &[u8]) -> Vec<&[u8]> {
    s.split(|b| *b == b' ')
        .map(trim_space)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Removes white space around the text, `strings.TrimSpace`.
pub(crate) fn trim_space(s: &[u8]) -> &[u8] {
    let mut chars = rune_indices(s)
        .filter(|(_, c)| !c.is_whitespace())
        .map(|(i, _)| i);
    let Some(start) = chars.next() else {
        return &[];
    };

    let last = chars.last().unwrap_or(start);
    let (_, width) = agh_base::bytestring::decode_rune(&s[last..]);

    &s[start..last + width]
}

/// Reports whether `s` contains `sub`, which must be lowercase ASCII, in any
/// case.
pub(crate) fn contains_ignore_case(s: &[u8], sub: &[u8]) -> bool {
    s.windows(sub.len()).any(|w| w.eq_ignore_ascii_case(sub))
}
