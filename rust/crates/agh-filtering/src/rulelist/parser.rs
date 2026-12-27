//! The parser of downloaded rule lists, `rulelist/parser.go`.  It takes the
//! data in pieces and follows the limits of Go's `bufio.Scanner`.

use std::fmt;
use std::io::{self, Read, Write};

use agh_base::stringutil::trim_space_bytes;

/// The longest line including its end, `bufio.MaxScanTokenSize`.
const MAX_TOKEN_SIZE: usize = 64 * 1024;

const TITLE_PATTERN: &[u8] = b"! Title: ";

/// An error of [`Parser`], with the Go text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// The data is likely HTML.
    Html,
    /// The line is likely from a binary file.
    Binary {
        line: usize,
        column: usize,
        byte: u8,
    },
    /// A line is longer than the maximum.
    TooLong,
    /// Reading the source failed.
    Read(String),
    /// Writing the rules failed.
    Write(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Html => f.write_str("data is HTML, not plain text"),
            Self::Binary { line, column, byte } => {
                write!(
                    f,
                    "line {line}: character {column}: likely binary character "
                )?;
                match byte {
                    7 => f.write_str("'\\a'"),
                    8 => f.write_str("'\\b'"),
                    11 => f.write_str("'\\v'"),
                    12 => f.write_str("'\\f'"),
                    b => write!(f, "'\\x{b:02x}'"),
                }
            }
            Self::TooLong => f.write_str("scanning filter contents: bufio.Scanner: token too long"),
            Self::Read(err) => write!(f, "scanning filter contents: {err}"),
            Self::Write(err) => write!(f, "writing rule line: {err}"),
        }
    }
}

impl std::error::Error for ParseError {}

/// What a list contains, `rulelist.ParseResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParseResult {
    /// The title of the list, or empty.
    pub title: String,
    /// The number of rules, without empty lines and comments.
    pub rules_count: usize,
    /// The number of bytes written.
    pub bytes_written: usize,
    /// The CRC-32 of the rules.
    pub checksum: u32,
}

/// Counts rules and removes comments from a list.
#[derive(Default)]
pub struct Parser {
    result: ParseResult,
    crc: crc32fast::Hasher,
    title_found: bool,
    line: usize,
    pending: Vec<u8>,
}

impl Parser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Handles the next piece of the data and writes the rules to `dst`.
    pub fn push(&mut self, mut data: &[u8], dst: &mut dyn Write) -> Result<(), ParseError> {
        while let Some(end) = data.iter().position(|&b| b == b'\n') {
            let head = &data[..end];
            data = &data[end + 1..];
            if self.pending.len() + head.len() >= MAX_TOKEN_SIZE {
                return Err(ParseError::TooLong);
            }
            if self.pending.is_empty() {
                self.process_line(head, dst)?;
            } else {
                let mut line = std::mem::take(&mut self.pending);
                line.extend_from_slice(head);
                self.process_line(&line, dst)?;
            }
        }

        if self.pending.len() + data.len() >= MAX_TOKEN_SIZE {
            return Err(ParseError::TooLong);
        }
        self.pending.extend_from_slice(data);

        Ok(())
    }

    /// Handles the last line.  `read_err` is the error that ended the source,
    /// which Go returns after the data before it.
    pub fn finish(
        mut self,
        read_err: Option<String>,
        dst: &mut dyn Write,
    ) -> Result<ParseResult, ParseError> {
        let last = std::mem::take(&mut self.pending);
        if !last.is_empty() {
            self.process_line(&last, dst)?;
        }
        if let Some(err) = read_err {
            return Err(ParseError::Read(err));
        }
        self.result.checksum = self.crc.finalize();

        Ok(self.result)
    }

    fn process_line(&mut self, line: &[u8], dst: &mut dyn Write) -> Result<(), ParseError> {
        self.line += 1;
        // `bufio.ScanLines` drops one carriage return.
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let trimmed = trim_space_bytes(line);
        if self.result.bytes_written == 0 && is_html_line(trimmed) {
            return Err(ParseError::Html);
        }

        let (bad, is_rule) = if self.title_found {
            parse_line(trimmed)
        } else {
            self.parse_line_title(trimmed)
        };
        if let Some(i) = bad {
            let offset = line.len() - trimmed_start_len(line, trimmed);

            return Err(ParseError::Binary {
                line: self.line,
                column: i + offset + 1,
                byte: trimmed[i],
            });
        }
        if !is_rule {
            return Ok(());
        }

        self.result.rules_count += 1;
        self.crc.update(trimmed);
        dst.write_all(trimmed)
            .and_then(|()| dst.write_all(b"\n"))
            .map_err(|err| ParseError::Write(err.to_string()))?;
        self.result.bytes_written += trimmed.len() + 1;

        Ok(())
    }

    /// Like [`parse_line`], but looks for the title.
    fn parse_line_title(&mut self, line: &[u8]) -> (Option<usize>, bool) {
        match line.first() {
            None | Some(b'#') => (None, false),
            Some(b'!') => {
                if let Some(rest) = line.strip_prefix(TITLE_PATTERN) {
                    let title = trim_space_bytes(rest);
                    self.result.title = String::from_utf8_lossy(title).into_owned();
                    self.title_found = true;
                }

                (None, false)
            }
            Some(_) => find_binary(line),
        }
    }
}

/// The length of `line` from the start of `trimmed` to its end.
fn trimmed_start_len(line: &[u8], trimmed: &[u8]) -> usize {
    // `trimmed` is a subslice of `line`.
    line.len() - (trimmed.as_ptr() as usize - line.as_ptr() as usize)
}

fn is_html_line(line: &[u8]) -> bool {
    let has = |prefix: &[u8]| {
        line.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };

    has(b"<html") || has(b"<!doctype")
}

fn likely_binary(b: u8) -> bool {
    (b < b' ' || b == 0x7f) && !matches!(b, b'\n' | b'\r' | b'\t')
}

fn find_binary(line: &[u8]) -> (Option<usize>, bool) {
    let bad = line.iter().position(|&b| likely_binary(b));

    (bad, bad.is_none())
}

fn parse_line(line: &[u8]) -> (Option<usize>, bool) {
    match line.first() {
        None | Some(b'#' | b'!') => (None, false),
        Some(_) => find_binary(line),
    }
}

/// Parses a whole source into `dst`.
pub fn parse_reader(mut src: impl Read, dst: &mut dyn Write) -> Result<ParseResult, ParseError> {
    let mut parser = Parser::new();
    let mut buf = vec![0; MAX_TOKEN_SIZE];
    let read_err = loop {
        match src.read(&mut buf) {
            Ok(0) => break None,
            Ok(n) => parser.push(&buf[..n], dst)?,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => break Some(err.to_string()),
        }
    };

    parser.finish(read_err, dst)
}
