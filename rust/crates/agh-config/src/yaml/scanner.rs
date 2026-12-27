//! Characters to tokens, a port of `scanner.go` without the comments that it
//! keeps, which don't matter when a document is decoded.

use std::collections::VecDeque;

use super::MAX_DEPTH;
use super::reader::{Input, decode};

/// A position in the input.  Lines and columns start at one.
#[derive(Clone, Copy, Debug)]
pub(super) struct Mark {
    pub index: usize,
    pub line: u64,
    pub column: i64,
}

#[derive(Clone, Debug)]
pub(super) enum Kind {
    StreamStart,
    StreamEnd,
    VersionDirective(u32, u32),
    TagDirective(String, String),
    DocumentStart,
    DocumentEnd,
    BlockSequenceStart,
    BlockMappingStart,
    BlockEnd,
    FlowSequenceStart,
    FlowSequenceEnd,
    FlowMappingStart,
    FlowMappingEnd,
    BlockEntry,
    FlowEntry,
    Key,
    Value,
    Alias(String),
    Anchor(String),
    Tag(String, String),
    Scalar(String, bool),
}

#[derive(Clone, Debug)]
pub(super) struct Token {
    pub kind: Kind,
    pub start: Mark,
    pub end: Mark,
}

/// The message of a failed scan or parse, already formatted.
pub(super) type Result<T> = std::result::Result<T, String>;

/// An error at a line.
pub(super) fn line_error(line: u64, message: &str) -> String {
    if line == 0 {
        format!("yaml: {message}")
    } else {
        format!("yaml: line {line}: {message}")
    }
}

#[derive(Clone, Copy, Debug)]
struct SimpleKey {
    required: bool,
    flow_level: usize,
    token_number: usize,
    mark: Mark,
}

impl Default for SimpleKey {
    fn default() -> Self {
        Self {
            required: false,
            flow_level: 0,
            token_number: 0,
            mark: Mark {
                index: 0,
                line: 0,
                column: 0,
            },
        }
    }
}

/// What the last token of the queue was, even if it has been taken.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    Value,
    Key,
    FlowMappingStart,
    FlowSequenceStart,
    FlowEntry,
    BlockEntry,
    Other,
}

pub(super) struct Scanner {
    input: Input,
    pos: usize,
    /// End of the part of Go's decoded input buffer currently available.
    go_buffer_end: usize,
    /// Number of complete 512-byte raw reads already loaded.
    go_loaded_chunks: usize,
    /// A line-comment lookahead swallowed this raw-buffer reader error.
    ignored_reader_chunk: Option<usize>,
    mark: Mark,
    tokens: VecDeque<Token>,
    taken: usize,
    last: Last,
    last_end: Mark,
    flow_level: usize,
    indent: i64,
    indents: Vec<i64>,
    simple_key_allowed: bool,
    simple_key_possible: bool,
    simple_key: SimpleKey,
    simple_key_stack: Vec<SimpleKey>,
    stream_start_produced: bool,
    block_indent_tab: Option<Mark>,
    /// The number of line breaks since the last character that isn't blank.
    newlines: usize,
    /// End of Go's input buffer after an interior BOM becomes buffer[0].
    go_bom_buffer_end: Option<usize>,
    /// A refill from inside a plain scalar leaves Go's BOM check active at EOF.
    go_bom_skip_at_end: bool,
    /// Whether the leading BOM still remains at the start of Go's buffer.
    go_initial_bom: bool,
}

fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn is_flow_indicator(b: u8) -> bool {
    matches!(b, b'[' | b']' | b'{' | b'}' | b',')
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn hex(b: u8) -> Option<u32> {
    char::from(b).to_digit(16)
}

fn width(b: u8) -> usize {
    match b {
        0x00..=0x7F => 1,
        0x80..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    }
}

impl Scanner {
    pub(super) fn new(input: &[u8]) -> Self {
        let input = decode(input);
        let go_initial_bom = input.text.starts_with(b"\xef\xbb\xbf");
        let start = Mark {
            index: 0,
            line: 1,
            column: 1,
        };

        Self {
            input,
            pos: 0,
            go_buffer_end: 0,
            go_loaded_chunks: 0,
            ignored_reader_chunk: None,
            mark: start,
            tokens: VecDeque::new(),
            taken: 0,
            last: Last::Other,
            last_end: start,
            flow_level: 0,
            indent: -1,
            indents: Vec::new(),
            simple_key_allowed: true,
            simple_key_possible: false,
            simple_key: SimpleKey::default(),
            simple_key_stack: Vec::new(),
            stream_start_produced: false,
            block_indent_tab: None,
            newlines: 0,
            go_bom_buffer_end: None,
            go_bom_skip_at_end: false,
            go_initial_bom,
        }
    }

    /// The byte `k` bytes ahead, or zero after the end.
    fn at(&self, k: usize) -> u8 {
        self.input.text.get(self.pos + k).copied().unwrap_or(0)
    }

    /// Fails if the reader of Go would have failed by now.
    fn check_reader(&self) -> Result<()> {
        match &self.input.error {
            Some(f) if self.pos >= f.at => Err(line_error(0, &f.message)),
            _ => Ok(()),
        }
    }

    /// Models Go's `updateBuffer`: a refill decodes a full 512-byte raw chunk,
    /// even when the caller asked for only a few characters. If that refill
    /// fails, Go keeps the valid prefix already decoded from that chunk.
    fn ensure_buffer(&mut self, characters: usize) -> Result<()> {
        while self.buffered_characters() < characters {
            let chunk = self.go_loaded_chunks;
            if let Some(failure) = self.input.error.as_ref().filter(|f| f.chunk == chunk) {
                if chunk > 0 && self.go_initial_bom && self.pos > 0 {
                    self.go_initial_bom = false;
                }
                if failure.at_end {
                    // Go reports an incomplete final rune only when scanning
                    // reaches it. Keep the valid prefix available so an
                    // earlier YAML syntax error can take precedence.
                    self.go_buffer_end = self.input.text.len();
                    self.go_loaded_chunks += 1;
                    break;
                }
                let at = failure.at;
                let message = failure.message.clone();
                self.go_buffer_end = at.min(self.input.text.len());
                if self.ignored_reader_chunk == Some(chunk) {
                    self.go_loaded_chunks += 1;
                    self.ignored_reader_chunk = None;
                    break;
                }
                return Err(line_error(0, &message));
            }
            let Some(&end) = self.input.chunks.get(chunk) else {
                break;
            };
            if chunk > 0 && self.go_initial_bom && self.pos > 0 {
                self.go_initial_bom = false;
            }
            self.go_buffer_end = end;
            self.go_loaded_chunks += 1;
        }

        Ok(())
    }

    fn buffered_characters(&self) -> usize {
        let end = self.go_buffer_end.min(self.input.text.len());
        self.input
            .text
            .get(self.pos..end)
            .unwrap_or_default()
            .iter()
            .filter(|&&b| b & 0xC0 != 0x80)
            .count()
    }

    fn is_break_at(&self, k: usize) -> bool {
        match self.at(k) {
            b'\r' | b'\n' => true,
            0xC2 => self.at(k + 1) == 0x85,
            0xE2 => self.at(k + 1) == 0x80 && matches!(self.at(k + 2), 0xA8 | 0xA9),
            _ => false,
        }
    }

    fn is_break(&self) -> bool {
        self.is_break_at(0)
    }

    fn is_end(&self) -> bool {
        self.pos >= self.input.text.len()
    }

    fn breakz_at(&self, k: usize) -> bool {
        self.at(k) == 0 || self.is_break_at(k)
    }

    fn breakz(&self) -> bool {
        self.breakz_at(0)
    }

    fn blankz_at(&self, k: usize) -> bool {
        is_blank(self.at(k)) || self.breakz_at(k)
    }

    fn blankz(&self) -> bool {
        self.blankz_at(0)
    }

    fn skip(&mut self) {
        let b = self.at(0);
        if !is_blank(b) {
            self.newlines = 0;
        }
        self.mark.index += 1;
        self.mark.column += 1;
        self.pos += width(b);
        if self.pos >= 512 {
            self.go_initial_bom = false;
        }
    }

    fn skip_blanks(&mut self) -> Result<()> {
        loop {
            self.ensure_buffer(1)?;
            if !is_blank(self.at(0)) {
                break;
            }
            self.skip();
        }

        Ok(())
    }

    /// Copies one character.
    fn read(&mut self, out: &mut Vec<u8>) {
        let end = (self.pos + width(self.at(0))).min(self.input.text.len());
        out.extend_from_slice(self.input.text.get(self.pos..end).unwrap_or_default());
        self.skip();
    }

    /// Passes a line break and returns what it stands for in a scalar.
    fn read_line(&mut self, out: &mut Vec<u8>) {
        let (bytes, chars, text): (usize, usize, &[u8]) = match self.at(0) {
            b'\r' if self.at(1) == b'\n' => (2, 2, b"\n"),
            b'\r' | b'\n' => (1, 1, b"\n"),
            0xC2 if self.at(1) == 0x85 => (2, 1, b"\n"),
            0xE2 if self.is_break() && self.at(2) == 0xA8 => (3, 1, "\u{2028}".as_bytes()),
            0xE2 if self.is_break() => (3, 1, "\u{2029}".as_bytes()),
            _ => return,
        };
        out.extend_from_slice(text);
        self.pos += bytes;
        self.mark.index += chars;
        self.mark.column = 1;
        self.mark.line += 1;
        self.newlines += 1;
        if self.pos >= 512 {
            self.go_initial_bom = false;
        }
    }

    fn skip_line(&mut self) {
        self.read_line(&mut Vec::new());
    }

    fn skip_to_break(&mut self) -> Result<()> {
        loop {
            self.ensure_buffer(1)?;
            if self.breakz() {
                break;
            }
            self.skip();
        }

        Ok(())
    }

    fn fail<T>(&self, mark: Mark, message: &str) -> Result<T> {
        // The reader may have failed before the scanner got here.
        self.check_reader()?;

        Err(line_error(mark.line, message))
    }

    fn fail_here<T>(&self, message: &str) -> Result<T> {
        self.fail(self.mark, message)
    }

    fn token(&mut self, kind: Kind, start: Mark) -> Token {
        Token {
            kind,
            start,
            end: self.mark,
        }
    }

    fn push(&mut self, token: Token) {
        self.last = match token.kind {
            Kind::Value => Last::Value,
            Kind::Key => Last::Key,
            Kind::FlowMappingStart => Last::FlowMappingStart,
            Kind::FlowSequenceStart => Last::FlowSequenceStart,
            Kind::FlowEntry => Last::FlowEntry,
            Kind::BlockEntry => Last::BlockEntry,
            _ => Last::Other,
        };
        self.last_end = token.end;
        self.tokens.push_back(token);
    }

    fn insert(&mut self, number: usize, token: Token) {
        let at = number.saturating_sub(self.taken);
        if at >= self.tokens.len() {
            self.push(token);
        } else {
            self.tokens.insert(at, token);
        }
    }

    /// Returns the next token without taking it.
    pub(super) fn peek(&mut self) -> Result<&Token> {
        loop {
            if self.tokens.len() > 2 {
                let first = self
                    .simple_key_stack
                    .first()
                    .or_else(|| self.simple_key_possible.then_some(&self.simple_key))
                    .map(|k| k.token_number);
                if first != Some(self.taken) {
                    break;
                }
            }
            self.fetch()?;
        }

        match self.tokens.front() {
            Some(token) => Ok(token),
            None => Err("yaml: no token".to_owned()),
        }
    }

    /// Takes the token that [`Scanner::peek`] returned.
    pub(super) fn advance(&mut self) {
        if self.tokens.pop_front().is_some() {
            self.taken += 1;
        }
    }

    /// Fails if fewer than four characters are left before the input ends
    /// within one: Go asks for that many at the start of a token and of each line of a scalar.
    fn check_token_start(&mut self) -> Result<()> {
        // At token start, Go may compact the unread suffix before refilling
        // its four-character lookahead.  An interior BOM in that suffix then
        // becomes buffer[0], where its line-start check can affect the next
        // line even though the BOM was part of this token's value.
        self.note_bom_refill(self.flow_level == 0);
        self.ensure_buffer(4)?;
        self.check_reader()?;
        if self.go_initial_bom && self.go_refill_starts_at_bom() {
            // Fetching a token asks Go's scanner for four characters.  If that
            // lookahead refills the short initial buffer, its compaction drops
            // the leading BOM before the next line is scanned.
            self.go_initial_bom = false;
        }
        if let Some(f) = &self.input.error
            && ((f.at_end
                && self
                    .input
                    .text
                    .get(self.pos..)
                    .is_none_or(|r| r.iter().filter(|&&b| b & 0xC0 != 0x80).count() < 4))
                || (!f.at_end && self.pos.saturating_add(4) > f.at))
        {
            return Err(line_error(0, &f.message));
        }

        Ok(())
    }

    fn fetch(&mut self) -> Result<()> {
        self.check_reader()?;
        self.ensure_buffer(1)?;
        if !self.stream_start_produced {
            self.stream_start_produced = true;
            let token = self.token(Kind::StreamStart, self.mark);
            self.push(token);

            return Ok(());
        }

        let scan_mark = self.mark;
        self.scan_to_next_token()?;
        self.unroll_indent(self.mark.column, scan_mark);
        self.check_token_start()?;

        if self.is_end() {
            return self.fetch_stream_end();
        }
        let column = self.mark.column;
        if column == 1 && self.at(0) == b'%' {
            return self.fetch_directive();
        }
        if column == 1 && self.at_marker(b'-') {
            return self.fetch_document_indicator(Kind::DocumentStart);
        }
        if column == 1 && self.at_marker(b'.') {
            return self.fetch_document_indicator(Kind::DocumentEnd);
        }

        self.fetch_content()?;
        self.check_reader()?;

        if self.newlines == 0 && self.at(0) == b'#' && self.last_end.index == self.mark.index {
            return self.fail_here("found a comment without preceding whitespace");
        }

        self.scan_line_comment()?;
        self.check_reader()?;

        Ok(())
    }

    /// Mirrors Go's deferred line-comment lookahead. Errors found while
    /// looking ahead without a comment are ignored by go-yaml; once a comment
    /// is found, consuming it propagates reader errors.
    fn scan_line_comment(&mut self) -> Result<()> {
        if self.newlines > 0 || self.last == Last::BlockEntry {
            return Ok(());
        }

        let start = self.pos;
        let mut comment = None;
        for peek in 0..512 {
            if self.buffered_characters() <= peek {
                if self.ensure_buffer(peek + 1).is_err() {
                    self.ignored_reader_chunk = Some(self.go_loaded_chunks);
                    break;
                }
            }
            let mut at = start;
            for _ in 0..peek {
                let Some(&b) = self.input.text.get(at) else {
                    break;
                };
                at += width(b);
            }
            let b = self.input.text.get(at).copied().unwrap_or(0);
            if is_blank(b) {
                continue;
            }
            if b == b'#' {
                comment = Some(at);
            }
            break;
        }

        let Some(comment_at) = comment else {
            return Ok(());
        };
        while self.pos < comment_at {
            self.ensure_buffer(1)?;
            if self.is_break() {
                self.skip_line();
            } else {
                self.skip();
            }
        }
        loop {
            self.ensure_buffer(1)?;
            if self.breakz() {
                break;
            }
            self.skip();
        }

        Ok(())
    }

    fn at_marker(&self, c: u8) -> bool {
        self.at(0) == c && self.at(1) == c && self.at(2) == c && self.blankz_at(3)
    }

    fn fetch_content(&mut self) -> Result<()> {
        let c = self.at(0);
        let flow = self.flow_level > 0;
        match c {
            b'[' => return self.fetch_flow_start(Kind::FlowSequenceStart),
            b'{' => return self.fetch_flow_start(Kind::FlowMappingStart),
            b']' => return self.fetch_flow_end(Kind::FlowSequenceEnd),
            b'}' => return self.fetch_flow_end(Kind::FlowMappingEnd),
            b',' => return self.fetch_flow_entry(),
            b'-' if self.blankz_at(1) => return self.fetch_block_entry(),
            b'?' if self.blankz_at(1) => return self.fetch_key(),
            b':' => {
                // After these a colon that nothing separates from the next
                // character starts a plain scalar.
                let plain = matches!(self.last, Last::Value | Last::Key | Last::FlowMappingStart)
                    && !is_flow_indicator(self.at(1));
                let in_sequence = matches!(self.last, Last::FlowEntry | Last::FlowSequenceStart);
                if self.blankz_at(1) || (flow && !in_sequence && !plain) {
                    return self.fetch_value();
                }
            }
            b'*' => return self.fetch_anchor(true),
            b'&' => return self.fetch_anchor(false),
            b'!' => return self.fetch_tag(),
            b'|' if !flow => return self.fetch_block_scalar(true),
            b'>' if !flow => return self.fetch_block_scalar(false),
            b'\'' => return self.fetch_flow_scalar(true),
            b'"' => return self.fetch_flow_scalar(false),
            _ => {}
        }

        let indicator = b"-?:,[]{}#&*!|>'\"%@`".contains(&c);
        if !(self.blankz() || indicator)
            || (c == b'-' && !self.blankz_at(1) && !(flow && is_flow_indicator(self.at(1))))
            || (matches!(c, b'?' | b':') && !self.blankz_at(1))
        {
            return self.fetch_plain_scalar();
        }

        self.fail_here("found character that cannot start any token")
    }

    fn scan_to_next_token(&mut self) -> Result<()> {
        loop {
            self.check_reader()?;
            self.ensure_buffer(1)?;
            if self.mark.column == 1
                && (self.buffered_characters() > 0 || self.go_bom_buffer_end.is_some())
            {
                if self.go_buffer_starts_with_bom() {
                    // Go's isBOM examines buffer[0], not buffer[pos].  Once an
                    // interior BOM lands at buffer[0] during refill, Go skips
                    // the first character of each following line too.
                    self.skip();
                } else {
                    self.go_bom_buffer_end = None;
                    self.go_bom_skip_at_end = false;
                    if self
                        .input
                        .text
                        .get(self.pos..)
                        .is_some_and(|rest| rest.starts_with(b"\xef\xbb\xbf"))
                        && self.go_refill_starts_at_bom()
                    {
                        // The next token scan asks for four characters.  If
                        // fewer than four decoded characters remain in this
                        // 512-byte raw chunk, Go compacts the unread suffix,
                        // making this BOM the start of its scanner buffer.
                        let next_chunk = self
                            .input
                            .chunks
                            .get(self.go_loaded_chunks)
                            .copied()
                            .unwrap_or(self.input.text.len());
                        self.go_bom_buffer_end = Some(next_chunk);
                        self.go_bom_skip_at_end = false;
                    }
                }
            }

            while self.at(0) == b' '
                || ((self.flow_level > 0 || !self.simple_key_allowed) && self.at(0) == b'\t')
            {
                self.skip();
                self.ensure_buffer(1)?;
            }

            if self.flow_level == 0
                && self.at(0) == b'\t'
                && ((self.last == Last::BlockEntry && self.last_end.line == self.mark.line)
                    || (self.mark.line > self.last_end.line && self.mark.column > self.indent))
            {
                self.block_indent_tab = Some(self.mark);
                self.skip_blanks()?;
            }

            if self.flow_level == 0 && self.at(0) == b'\t' {
                let tab = self.mark;
                self.skip_blanks()?;
                let root_flow = self.indent < 0 && matches!(self.at(0), b'[' | b'{');
                if root_flow {
                    self.block_indent_tab = Some(tab);
                } else if !self.breakz() && self.at(0) != b'#' {
                    return self.fail(tab, "found character that cannot start any token");
                }
            }

            if self.at(0) == b'#' {
                self.scan_comments()?;
            }

            if !self.is_break() {
                return Ok(());
            }
            self.skip_line();
            if self.flow_level == 0 {
                self.simple_key_allowed = true;
            }
        }
    }

    /// Whether Go's four-character lookahead has to refill at this BOM.
    fn go_refill_starts_at_bom(&self) -> bool {
        let end = self.go_buffer_end.min(self.input.text.len());
        let characters = self
            .input
            .text
            .get(self.pos..end)
            .unwrap_or_default()
            .iter()
            .filter(|&&b| b & 0xC0 != 0x80)
            .count();

        (1..4).contains(&characters)
    }

    fn note_bom_refill(&mut self, skip_at_end: bool) {
        if !self.input.text.starts_with(b"\xef\xbb\xbf")
            && self
                .input
                .text
                .get(self.pos..)
                .is_some_and(|rest| rest.starts_with(b"\xef\xbb\xbf"))
            && self.go_refill_starts_at_bom()
        {
            let next_chunk = self
                .input
                .chunks
                .get(self.go_loaded_chunks)
                .copied()
                .unwrap_or(self.input.text.len());
            self.go_bom_buffer_end = Some(next_chunk);
            self.go_bom_skip_at_end = skip_at_end;
        }
    }

    fn go_buffer_starts_with_bom(&self) -> bool {
        self.go_initial_bom
            || self
                .go_bom_buffer_end
                .is_some_and(|end| self.pos < end || (self.go_bom_skip_at_end && self.pos == end))
    }

    /// Passes comments, with the blank lines between them.
    fn scan_comments(&mut self) -> Result<()> {
        loop {
            // Look for the next comment without passing anything.
            let mut k = 0;
            while is_blank(self.at(k)) || self.is_break_at(k) {
                k += 1;
            }
            if self.at(k) != b'#' || k >= 512 {
                return Ok(());
            }
            while self.at(0) != b'#' {
                if self.is_break() {
                    self.skip_line();
                } else {
                    self.skip();
                }
            }
            self.skip_to_break()?;
            self.ignore_comment_lookahead_error();
        }
    }

    /// Go ignores a reader error found while peeking ahead for comment text.
    fn ignore_comment_lookahead_error(&mut self) {
        let mut at = self.pos;
        let mut in_comment = false;
        for peek in 0..512 {
            if self.buffered_characters() <= peek && self.ensure_buffer(peek + 1).is_err() {
                self.ignored_reader_chunk = Some(self.go_loaded_chunks);
                return;
            }

            let byte = self.input.text.get(at).copied().unwrap_or(0);
            if byte == 0 {
                return;
            }
            if self.is_break_at(at.saturating_sub(self.pos)) {
                in_comment = false;
            } else if is_blank(byte) {
                // Blank lines can precede another comment in the lookahead.
            } else if byte == b'#' {
                in_comment = true;
            } else if !in_comment {
                return;
            }
            at += width(byte);
        }
    }

    fn save_simple_key(&mut self) -> Result<()> {
        let required = self.flow_level == 0 && self.indent == self.mark.column;
        if self.simple_key_allowed {
            self.remove_simple_key()?;
            self.simple_key_possible = true;
            self.simple_key = SimpleKey {
                required,
                flow_level: self.flow_level,
                token_number: self.taken + self.tokens.len(),
                mark: self.mark,
            };
        }

        Ok(())
    }

    fn remove_simple_key(&mut self) -> Result<()> {
        if self.simple_key.required {
            return self.fail_here("could not find expected ':'");
        }
        self.simple_key_possible = false;

        Ok(())
    }

    fn roll_indent(
        &mut self,
        column: i64,
        number: Option<usize>,
        kind: Kind,
        mark: Mark,
    ) -> Result<()> {
        if self.flow_level > 0 || self.indent >= column {
            return Ok(());
        }
        if let Some(tab) = self.block_indent_tab
            && tab.line == mark.line
        {
            return self.fail(
                tab,
                "found a tab character where an indentation space is expected",
            );
        }
        self.indents.push(self.indent);
        self.indent = column;
        if self.indents.len() > MAX_DEPTH {
            return self.fail_here(&format!("exceeded max depth of {MAX_DEPTH}"));
        }
        let token = Token {
            kind,
            start: mark,
            end: mark,
        };
        match number {
            Some(n) => self.insert(n, token),
            None => self.push(token),
        }

        Ok(())
    }

    fn unroll_indent(&mut self, column: i64, scan_mark: Mark) {
        if self.flow_level > 0 {
            return;
        }
        while self.indent > column {
            self.push(Token {
                kind: Kind::BlockEnd,
                start: scan_mark,
                end: scan_mark,
            });
            self.indent = self.indents.pop().unwrap_or(-1);
        }
    }

    fn fetch_stream_end(&mut self) -> Result<()> {
        if self.mark.column != 1 {
            self.mark.column = 1;
            self.mark.line += 1;
        }
        self.unroll_indent(-1, self.mark);
        self.remove_simple_key()?;
        self.simple_key = SimpleKey::default();
        self.simple_key_stack.clear();
        self.simple_key_allowed = false;
        let token = self.token(Kind::StreamEnd, self.mark);
        self.push(token);

        Ok(())
    }

    fn fetch_directive(&mut self) -> Result<()> {
        self.unroll_indent(-1, self.mark);
        self.remove_simple_key()?;
        self.simple_key_allowed = false;
        let token = self.scan_directive()?;
        self.push(token);

        Ok(())
    }

    fn fetch_document_indicator(&mut self, kind: Kind) -> Result<()> {
        self.unroll_indent(-1, self.mark);
        self.remove_simple_key()?;
        self.simple_key_allowed = false;
        let start = self.mark;
        self.skip();
        self.skip();
        self.skip();
        let token = self.token(kind, start);
        if matches!(token.kind, Kind::DocumentEnd) {
            self.skip_blanks()?;
            if !self.breakz() && self.at(0) != b'#' {
                return self.fail_here("found unexpected content after document-end marker");
            }
        }
        self.push(token);

        Ok(())
    }

    /// Makes a token of the next character.
    fn indicator(&mut self, kind: Kind) {
        let start = self.mark;
        self.skip();
        let token = self.token(kind, start);
        self.push(token);
    }

    fn fetch_flow_start(&mut self, kind: Kind) -> Result<()> {
        self.save_simple_key()?;
        self.flow_level += 1;
        if self.flow_level > MAX_DEPTH {
            return self.fail_here(&format!("exceeded max depth of {MAX_DEPTH}"));
        }
        if self.simple_key_possible {
            self.simple_key_stack.push(self.simple_key);
        }
        self.simple_key = SimpleKey::default();
        self.simple_key_allowed = true;
        self.indicator(kind);

        Ok(())
    }

    fn fetch_flow_end(&mut self, kind: Kind) -> Result<()> {
        self.remove_simple_key()?;
        if self.flow_level > 0 {
            self.flow_level -= 1;
            if let Some(&key) = self.simple_key_stack.last()
                && key.flow_level == self.flow_level
            {
                self.simple_key = key;
                self.simple_key_stack.pop();
                self.simple_key_possible = true;
            }
        }
        self.simple_key_allowed = false;
        self.indicator(kind);

        Ok(())
    }

    fn fetch_flow_entry(&mut self) -> Result<()> {
        self.remove_simple_key()?;
        self.simple_key_allowed = true;
        self.indicator(Kind::FlowEntry);

        Ok(())
    }

    fn fetch_block_entry(&mut self) -> Result<()> {
        if self.flow_level == 0 {
            if !self.simple_key_allowed {
                return self.fail_here("block sequence entries are not allowed in this context");
            }
            self.roll_indent(self.mark.column, None, Kind::BlockSequenceStart, self.mark)?;
        }
        self.remove_simple_key()?;
        self.simple_key_allowed = true;
        self.indicator(Kind::BlockEntry);

        Ok(())
    }

    fn fetch_key(&mut self) -> Result<()> {
        if self.flow_level == 0 {
            if !self.simple_key_allowed {
                return self.fail_here("mapping keys are not allowed in this context");
            }
            self.roll_indent(self.mark.column, None, Kind::BlockMappingStart, self.mark)?;
        }
        self.remove_simple_key()?;
        self.simple_key_allowed = self.flow_level == 0;
        self.indicator(Kind::Key);

        Ok(())
    }

    fn fetch_value(&mut self) -> Result<()> {
        if self.flow_level > 0 && self.mark.column <= self.indent {
            return self.fail_here("mapping values are not allowed in this context");
        }
        let key = self.simple_key;
        if self.simple_key_possible && key.mark.line == self.mark.line {
            self.insert(
                key.token_number,
                Token {
                    kind: Kind::Key,
                    start: key.mark,
                    end: key.mark,
                },
            );
            self.roll_indent(
                key.mark.column,
                Some(key.token_number),
                Kind::BlockMappingStart,
                key.mark,
            )?;
            self.simple_key_possible = false;
            self.simple_key.required = false;
            self.simple_key_allowed = false;
        } else {
            if self.flow_level == 0 {
                if !self.simple_key_allowed {
                    return self.fail_here("mapping values are not allowed in this context");
                }
                self.roll_indent(self.mark.column, None, Kind::BlockMappingStart, self.mark)?;
            }
            self.simple_key_allowed = self.flow_level == 0;
        }
        self.indicator(Kind::Value);

        Ok(())
    }

    fn fetch_anchor(&mut self, alias: bool) -> Result<()> {
        self.save_simple_key()?;
        self.simple_key_allowed = false;
        let token = self.scan_anchor(alias)?;
        self.push(token);

        Ok(())
    }

    fn fetch_tag(&mut self) -> Result<()> {
        self.save_simple_key()?;
        self.simple_key_allowed = false;
        let token = self.scan_tag()?;
        self.push(token);

        Ok(())
    }

    fn fetch_block_scalar(&mut self, literal: bool) -> Result<()> {
        self.remove_simple_key()?;
        self.simple_key_allowed = true;
        let token = self.scan_block_scalar(literal)?;
        self.push(token);

        Ok(())
    }

    fn fetch_flow_scalar(&mut self, single: bool) -> Result<()> {
        self.save_simple_key()?;
        self.simple_key_allowed = false;
        let token = self.scan_flow_scalar(single)?;
        self.push(token);

        Ok(())
    }

    fn fetch_plain_scalar(&mut self) -> Result<()> {
        self.save_simple_key()?;
        self.simple_key_allowed = false;
        let token = self.scan_plain_scalar()?;
        self.push(token);

        Ok(())
    }

    fn scan_directive(&mut self) -> Result<Token> {
        let start = self.mark;
        self.skip();
        let mut name = Vec::new();
        loop {
            self.ensure_buffer(1)?;
            if !is_word(self.at(0)) {
                break;
            }
            self.read(&mut name);
        }
        if name.is_empty() {
            return self.fail_here("could not find expected directive name");
        }
        if !self.blankz() {
            return self.fail_here("found unexpected non-alphabetical character");
        }

        let kind = match name.as_slice() {
            b"YAML" => {
                self.skip_blanks()?;
                let major = self.scan_version_number()?;
                if self.at(0) != b'.' {
                    return self.fail_here("did not find expected digit or '.' character");
                }
                self.skip();
                let minor = self.scan_version_number()?;

                Kind::VersionDirective(major, minor)
            }
            b"TAG" => {
                self.skip_blanks()?;
                let handle = self.scan_tag_handle(true)?;
                if !is_blank(self.at(0)) {
                    return self.fail_here("did not find expected whitespace");
                }
                self.skip_blanks()?;
                let prefix = self.scan_tag_uri(true, "")?;
                if !self.blankz() {
                    return self.fail_here("did not find expected whitespace or line break");
                }

                Kind::TagDirective(handle, prefix)
            }
            _ => return self.fail_here("found unknown directive name"),
        };
        let token = self.token(kind, start);

        self.skip_blanks()?;
        if self.at(0) == b'#' {
            if self.mark.index == token.end.index {
                return self.fail_here("found a comment without preceding whitespace");
            }
            self.skip_to_break()?;
        }
        if !self.breakz() {
            return self.fail_here("did not find expected comment or line break");
        }
        self.skip_line();

        Ok(token)
    }

    fn scan_version_number(&mut self) -> Result<u32> {
        let mut value = 0;
        let mut length = 0;
        loop {
            self.ensure_buffer(1)?;
            if !self.at(0).is_ascii_digit() {
                break;
            }
            length += 1;
            if length > 2 {
                return self.fail_here("found extremely long version number");
            }
            value = value * 10 + u32::from(self.at(0) - b'0');
            self.skip();
        }
        if length == 0 {
            return self.fail_here("did not find expected version number");
        }

        Ok(value)
    }

    fn scan_anchor(&mut self, alias: bool) -> Result<Token> {
        let is_name = |b: u8| (0x21..=0x7E).contains(&b) && !is_flow_indicator(b);

        let start = self.mark;
        self.skip();
        self.ensure_buffer(1)?;
        // Go's reader buffer keeps its first BOM across token boundaries until
        // refill compacts the unread suffix.  Anchor scanning observes that
        // stale prefix when the unread name still belongs to the buffer.
        let go_buffer_starts_with_bom = self.go_buffer_starts_with_bom()
            && self
                .go_buffer_end
                .min(self.input.text.len())
                .saturating_sub(self.pos)
                > 2;
        let mut name = Vec::new();
        loop {
            self.ensure_buffer(1)?;
            if go_buffer_starts_with_bom || !is_name(self.at(0)) {
                break;
            }
            // A colon at the end isn't a part of the name.
            if self.at(0) == b':' {
                let mut n = 1;
                while self.at(n) == b':' {
                    n += 1;
                }
                if !is_name(self.at(n)) {
                    break;
                }
                for _ in 0..n {
                    self.read(&mut name);
                    self.ensure_buffer(1)?;
                }
            }
            self.read(&mut name);
        }

        if name.is_empty() || !(self.blankz() || b"?:,]}%@`".contains(&self.at(0))) {
            return self.fail_here("did not find expected alphabetic or numeric character");
        }
        let name = text(name);
        let kind = if alias {
            Kind::Alias(name)
        } else {
            Kind::Anchor(name)
        };

        Ok(self.token(kind, start))
    }

    fn scan_tag(&mut self) -> Result<Token> {
        self.ensure_buffer(2)?;
        let start = self.mark;
        let (handle, suffix) = if self.at(1) == b'<' {
            self.skip();
            self.skip();
            let suffix = self.scan_tag_uri(true, "")?;
            if self.at(0) != b'>' {
                return self.fail_here("did not find the expected '>'");
            }
            self.skip();

            (String::new(), suffix)
        } else {
            let handle = self.scan_tag_handle(false)?;
            if handle.len() > 1 && handle.ends_with('!') {
                let suffix = self.scan_tag_uri(false, "")?;

                (handle, suffix)
            } else {
                let suffix = self.scan_tag_uri(false, &handle)?;
                if suffix.is_empty() {
                    (String::new(), "!".to_owned())
                } else {
                    ("!".to_owned(), suffix)
                }
            }
        };

        let flow_end = self.flow_level > 0 && matches!(self.at(0), b',' | b']' | b'}');
        if !self.blankz() && !flow_end {
            return self.fail_here("did not find expected whitespace or line break");
        }

        Ok(self.token(Kind::Tag(handle, suffix), start))
    }

    fn scan_tag_handle(&mut self, directive: bool) -> Result<String> {
        self.ensure_buffer(1)?;
        if self.at(0) != b'!' {
            return self.fail_here("did not find expected '!'");
        }
        let mut handle = Vec::new();
        self.read(&mut handle);
        loop {
            self.ensure_buffer(1)?;
            if !is_word(self.at(0)) {
                break;
            }
            self.read(&mut handle);
        }
        self.ensure_buffer(1)?;
        if self.at(0) == b'!' {
            self.read(&mut handle);
        } else if directive && handle != b"!" {
            return self.fail_here("did not find expected '!'");
        }

        Ok(text(handle))
    }

    /// Scans the rest of a tag.  `head` is what has been taken as a handle.
    fn scan_tag_uri(&mut self, verbatim: bool, head: &str) -> Result<String> {
        let mut out = head.as_bytes().get(1..).unwrap_or_default().to_vec();
        let mut found = !head.is_empty();
        loop {
            self.ensure_buffer(1)?;
            let c = self.at(0);
            let uri = is_word(c)
                || b";/?:@&=+$.!~*'()%".contains(&c)
                || (verbatim && b",[]{}".contains(&c));
            if !uri {
                break;
            }
            if c == b'%' {
                self.scan_uri_escape(&mut out)?;
            } else {
                self.read(&mut out);
            }
            self.ensure_buffer(1)?;
            found = true;
        }

        if !verbatim {
            let c = self.at(0);
            let flow_end = self.flow_level > 0 && is_flow_indicator(c);
            if !(is_blank(c) || self.breakz()) && !flow_end && (0x20..=0x7E).contains(&c) {
                return self.fail_here(&format!(
                    "found character '{}' that is not allowed in a YAML tag",
                    char::from(c)
                ));
            }
        }
        if !found {
            return self.fail_here("did not find expected tag URI");
        }

        Ok(text(out))
    }

    fn scan_uri_escape(&mut self, out: &mut Vec<u8>) -> Result<()> {
        let mut rest = 0;
        loop {
            self.ensure_buffer(3)?;
            let octet = match (self.at(0), hex(self.at(1)), hex(self.at(2))) {
                (b'%', Some(high), Some(low)) => ((high << 4) + low) as u8,
                _ => return self.fail_here("did not find URI escaped octet"),
            };
            if rest == 0 {
                rest = match octet {
                    0x00..=0x7F => 1,
                    0xC0..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF7 => 4,
                    _ => return self.fail_here("found an incorrect leading UTF-8 octet"),
                };
            } else if octet & 0xC0 != 0x80 {
                return self.fail_here("found an incorrect trailing UTF-8 octet");
            }
            out.push(octet);
            self.skip();
            self.skip();
            self.skip();
            rest -= 1;
            if rest == 0 {
                return Ok(());
            }
        }
    }

    fn scan_block_scalar(&mut self, literal: bool) -> Result<Token> {
        const ZERO: &str = "found an indentation indicator equal to 0";

        let start = self.mark;
        self.skip();
        self.ensure_buffer(1)?;
        let mut chomping = 0;
        let mut increment = 0;
        if matches!(self.at(0), b'+' | b'-') {
            chomping = if self.at(0) == b'+' { 1 } else { -1 };
            self.skip();
            self.ensure_buffer(1)?;
            if self.at(0).is_ascii_digit() {
                if self.at(0) == b'0' {
                    return self.fail_here(ZERO);
                }
                increment = i64::from(self.at(0) - b'0');
                self.skip();
                self.ensure_buffer(1)?;
            }
        } else if self.at(0).is_ascii_digit() {
            if self.at(0) == b'0' {
                return self.fail_here(ZERO);
            }
            increment = i64::from(self.at(0) - b'0');
            self.skip();
            self.ensure_buffer(1)?;
            if matches!(self.at(0), b'+' | b'-') {
                chomping = if self.at(0) == b'+' { 1 } else { -1 };
                self.skip();
            }
        }

        let header_end = self.mark.index;
        self.skip_blanks()?;
        if self.at(0) == b'#' {
            if self.mark.index == header_end {
                return self.fail_here("found a comment without preceding whitespace");
            }
            self.skip_to_break()?;
        }
        if !self.breakz() {
            return self.fail_here("did not find expected comment or line break");
        }
        self.skip_line();
        let mut end = self.mark;

        let mut indent = 0;
        if increment > 0 {
            indent = if self.indent >= 0 {
                self.indent + increment
            } else {
                increment + 1
            };
        }
        let mut out = Vec::new();
        let mut leading_break = Vec::new();
        let mut trailing_breaks = Vec::new();
        self.scan_block_breaks(&mut indent, &mut trailing_breaks, start, &mut end)?;

        let mut leading_blank = false;
        while self.mark.column == indent && !self.is_end() {
            self.ensure_buffer(1)?;
            self.check_reader()?;
            let trailing_blank = is_blank(self.at(0));
            if !literal && !leading_blank && !trailing_blank && leading_break.starts_with(b"\n") {
                if trailing_breaks.is_empty() {
                    out.push(b' ');
                }
            } else {
                out.extend_from_slice(&leading_break);
            }
            leading_break.clear();
            out.append(&mut trailing_breaks);
            leading_blank = is_blank(self.at(0));
            let line_start = out.len();
            while !self.breakz() {
                self.read(&mut out);
                self.ensure_buffer(1)?;
            }
            let blank_line = out
                .get(line_start..)
                .is_some_and(|l| l.iter().all(|&b| is_blank(b)));
            if self.is_end() && blank_line {
                leading_break.push(b'\n');
            } else {
                self.read_line(&mut leading_break);
            }
            self.scan_block_breaks(&mut indent, &mut trailing_breaks, start, &mut end)?;
        }

        if chomping != -1 {
            out.append(&mut leading_break);
        }
        if chomping == 1 {
            out.append(&mut trailing_breaks);
        }

        Ok(Token {
            kind: Kind::Scalar(text(out), false),
            start,
            end,
        })
    }

    fn scan_block_breaks(
        &mut self,
        indent: &mut i64,
        breaks: &mut Vec<u8>,
        start: Mark,
        end: &mut Mark,
    ) -> Result<()> {
        *end = self.mark;
        let mut max_indent = 0;
        loop {
            self.ensure_buffer(1)?;
            self.check_reader()?;
            while (*indent == 0 || self.mark.column < *indent) && self.at(0) == b' ' {
                self.skip();
                self.ensure_buffer(1)?;
            }
            max_indent = max_indent.max(self.mark.column);
            if self.at(0) == b'\t'
                && ((*indent == 0 && self.mark.column <= self.indent)
                    || (*indent > 0 && self.mark.column < *indent))
            {
                return self
                    .fail_here("found a tab character where an indentation space is expected");
            }
            if !self.is_break() {
                break;
            }
            self.read_line(breaks);
            *end = self.mark;
        }

        if self.is_end()
            && self.mark.line > start.line
            && self.mark.column > 1
            && (*indent == 0 || self.mark.column <= *indent)
        {
            breaks.push(b'\n');
        }
        if *indent == 0 {
            *indent = max_indent.max(self.indent + 1).max(1);
        }

        Ok(())
    }

    fn scan_flow_scalar(&mut self, single: bool) -> Result<Token> {
        let quote = if single { b'\'' } else { b'"' };
        let start = self.mark;
        self.skip();

        let mut out = Vec::new();
        let mut leading_break = Vec::new();
        let mut trailing_breaks = Vec::new();
        let mut whitespaces = Vec::new();
        loop {
            self.check_token_start()?;
            if self.mark.column == 1 && (self.at_marker(b'-') || self.at_marker(b'.')) {
                return self.fail_here("found unexpected document indicator");
            }
            if self.is_end() {
                return self.fail_here("found unexpected end of stream");
            }

            let mut leading_blanks = false;
            while !self.blankz() {
                let c = self.at(0);
                if single && c == b'\'' && self.at(1) == b'\'' {
                    out.push(b'\'');
                    self.skip();
                    self.skip();
                } else if c == quote {
                    break;
                } else if !single && c == b'\\' && self.is_break_at(1) {
                    self.skip();
                    self.skip_line();
                    leading_blanks = true;

                    break;
                } else if !single && c == b'\\' {
                    self.scan_escape(&mut out)?;
                } else {
                    self.read(&mut out);
                    self.ensure_buffer(1)?;
                }
            }
            if self.at(0) == quote {
                break;
            }

            loop {
                self.ensure_buffer(1)?;
                if !(is_blank(self.at(0)) || self.is_break()) {
                    break;
                }
                if is_blank(self.at(0)) {
                    if leading_blanks {
                        self.skip();
                    } else {
                        self.read(&mut whitespaces);
                    }
                } else if leading_blanks {
                    self.read_line(&mut trailing_breaks);
                } else {
                    whitespaces.clear();
                    self.read_line(&mut leading_break);
                    leading_blanks = true;
                }
            }

            if leading_blanks {
                fold(&mut out, &mut leading_break, &mut trailing_breaks);
            } else {
                out.append(&mut whitespaces);
            }
        }
        self.skip();

        Ok(self.token(Kind::Scalar(text(out), false), start))
    }

    /// Scans an escape sequence of a double-quoted scalar.
    fn scan_escape(&mut self, out: &mut Vec<u8>) -> Result<()> {
        self.ensure_buffer(2)?;
        let mut digits = 0;
        let simple: &str = match self.at(1) {
            b'0' => "\0",
            b'a' => "\x07",
            b'b' => "\x08",
            b't' | b'\t' => "\t",
            b'n' => "\n",
            b'v' => "\x0b",
            b'f' => "\x0c",
            b'r' => "\r",
            b'e' => "\x1b",
            b' ' => " ",
            b'"' => "\"",
            b'/' => "/",
            b'\\' => "\\",
            b'N' => "\u{85}",
            b'_' => "\u{a0}",
            b'L' => "\u{2028}",
            b'P' => "\u{2029}",
            b'x' => {
                digits = 2;
                ""
            }
            b'u' => {
                digits = 4;
                ""
            }
            b'U' => {
                digits = 8;
                ""
            }
            _ => return self.fail_here("found unknown escape character"),
        };
        out.extend_from_slice(simple.as_bytes());
        self.skip();
        self.skip();
        if digits == 0 {
            return Ok(());
        }

        self.ensure_buffer(digits)?;
        let mut value: u64 = 0;
        for k in 0..digits {
            let Some(digit) = hex(self.at(k)) else {
                return self.fail_here("did not find expected hexadecimal number");
            };
            value = (value << 4) + u64::from(digit);
        }
        let Some(c) = u32::try_from(value).ok().and_then(char::from_u32) else {
            return self.fail_here("found invalid Unicode character escape code");
        };
        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        for _ in 0..digits {
            self.skip();
        }

        Ok(())
    }

    fn scan_plain_scalar(&mut self) -> Result<Token> {
        let mut out = Vec::new();
        let mut leading_break = Vec::new();
        let mut trailing_breaks = Vec::new();
        let mut whitespaces = Vec::new();
        let mut leading_blanks = false;
        let indent = self.indent + 1;
        let start = self.mark;
        let mut end = self.mark;
        loop {
            self.note_bom_refill(self.flow_level == 0);
            self.check_token_start()?;
            if self.mark.column == 1 && (self.at_marker(b'-') || self.at_marker(b'.')) {
                break;
            }
            if self.at(0) == b'#' {
                break;
            }
            while !self.blankz() {
                let c = self.at(0);
                if c == b':' && self.blankz_at(1) {
                    break;
                }
                if self.flow_level > 0
                    && (is_flow_indicator(c)
                        || (c == b':' && matches!(self.at(1), b' ' | b',' | b']' | b'}')))
                {
                    break;
                }
                if leading_blanks {
                    fold(&mut out, &mut leading_break, &mut trailing_breaks);
                    leading_blanks = false;
                } else {
                    out.append(&mut whitespaces);
                }
                self.read(&mut out);
                self.ensure_buffer(2)?;
                end = self.mark;
            }
            if !(is_blank(self.at(0)) || self.is_break()) {
                break;
            }

            self.ensure_buffer(1)?;
            let mut bad_tab = None;
            loop {
                self.ensure_buffer(1)?;
                if !(is_blank(self.at(0)) || self.is_break()) {
                    break;
                }
                if is_blank(self.at(0)) {
                    if leading_blanks
                        && self.mark.column < indent
                        && self.at(0) == b'\t'
                        && bad_tab.is_none()
                    {
                        bad_tab = Some(self.mark);
                    }
                    if leading_blanks {
                        self.skip();
                    } else {
                        self.read(&mut whitespaces);
                    }
                } else {
                    if leading_blanks {
                        self.read_line(&mut trailing_breaks);
                    } else {
                        whitespaces.clear();
                        self.read_line(&mut leading_break);
                        leading_blanks = true;
                    }
                    bad_tab = None;
                }
            }
            if let Some(tab) = bad_tab
                && !self.is_end()
                && self.at(0) != b'#'
            {
                return self.fail(tab, "found a tab character that violates indentation");
            }
            if self.flow_level == 0 && self.mark.column < indent {
                break;
            }
        }

        if leading_blanks {
            self.simple_key_allowed = true;
        }

        Ok(Token {
            kind: Kind::Scalar(text(out), true),
            start,
            end,
        })
    }
}

/// Joins the line breaks between two parts of a scalar.
fn fold(out: &mut Vec<u8>, leading: &mut Vec<u8>, trailing: &mut Vec<u8>) {
    if leading.starts_with(b"\n") {
        if trailing.is_empty() {
            out.push(b' ');
        }
    } else {
        out.extend_from_slice(leading);
    }
    leading.clear();
    out.append(trailing);
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes)
        .unwrap_or_else(|e| agh_base::bytestring::lossy(e.as_bytes()).into_owned())
}
