//! Tokens to events, a port of `parser.go`.

use super::scanner::{Kind, Mark, Result, Scanner, Token, line_error};

#[derive(Debug)]
pub(super) enum Event {
    DocumentEnd,
    StreamEnd,
    Alias(String),
    Scalar {
        anchor: Option<String>,
        tag: Option<String>,
        value: String,
        plain: bool,
    },
    /// The start of a sequence or, if `mapping`, of a mapping.
    Start {
        mapping: bool,
        anchor: Option<String>,
        tag: Option<String>,
    },
    End,
}

#[derive(Clone, Copy)]
enum State {
    StreamStart,
    DocumentStart { implicit: bool },
    DocumentContent,
    DocumentEnd,
    BlockNode,
    BlockSequenceEntry { first: bool },
    IndentlessSequenceEntry,
    BlockMappingKey { first: bool },
    BlockMappingValue,
    FlowSequenceEntry { first: bool },
    PairKey,
    PairValue,
    PairEnd,
    FlowMappingKey { first: bool },
    FlowMappingValue { empty: bool },
    End,
}

pub(super) struct Parser {
    scanner: Scanner,
    state: State,
    states: Vec<State>,
    /// Where the open collections start.
    marks: Vec<Mark>,
    tag_directives: Vec<(String, String)>,
}

/// What a parser function makes: an event and its line.
type Parsed = Result<(Event, u64)>;

fn empty(mark: Mark) -> Parsed {
    Ok((
        Event::Scalar {
            anchor: None,
            tag: None,
            value: String::new(),
            plain: true,
        },
        mark.line,
    ))
}

fn fail<T>(mark: Mark, message: &str) -> Result<T> {
    Err(line_error(mark.line, message))
}

impl Parser {
    pub(super) fn new(input: &[u8]) -> Self {
        Self {
            scanner: Scanner::new(input),
            state: State::StreamStart,
            states: Vec::new(),
            marks: Vec::new(),
            tag_directives: Vec::new(),
        }
    }

    fn peek(&mut self) -> Result<Token> {
        self.scanner.peek().cloned()
    }

    fn skip(&mut self) {
        self.scanner.advance();
    }

    fn pop_state(&mut self) {
        self.state = self.states.pop().unwrap_or(State::End);
    }

    /// Returns the next event of the document.
    pub(super) fn parse(&mut self) -> Parsed {
        match self.state {
            State::StreamStart => {
                self.peek()?;
                self.skip();
                self.state = State::DocumentStart { implicit: true };

                self.parse()
            }
            State::DocumentStart { implicit } => self.document_start(implicit),
            State::DocumentContent => self.document_content(),
            State::DocumentEnd => self.document_end(),
            State::BlockNode => self.node(true, false),
            State::BlockSequenceEntry { first } => self.block_sequence_entry(first),
            State::IndentlessSequenceEntry => self.indentless_sequence_entry(),
            State::BlockMappingKey { first } => self.block_mapping_key(first),
            State::BlockMappingValue => self.block_mapping_value(),
            State::FlowSequenceEntry { first } => self.flow_sequence_entry(first),
            State::PairKey => self.pair_key(),
            State::PairValue => self.pair_value(),
            State::PairEnd => {
                let token = self.peek()?;
                self.state = State::FlowSequenceEntry { first: false };

                Ok((Event::End, token.start.line))
            }
            State::FlowMappingKey { first } => self.flow_mapping_key(first),
            State::FlowMappingValue { empty } => self.flow_mapping_value(empty),
            State::End => Ok((Event::StreamEnd, 0)),
        }
    }

    /// Parses up to the first event of the first document.
    fn document_start(&mut self, implicit: bool) -> Parsed {
        let mut token = self.peek()?;
        while matches!(token.kind, Kind::DocumentEnd) {
            self.skip();
            token = self.peek()?;
        }
        match token.kind {
            Kind::StreamEnd => {
                self.skip();
                self.state = State::End;

                Ok((Event::StreamEnd, token.start.line))
            }
            Kind::VersionDirective(..) | Kind::TagDirective(..) | Kind::DocumentStart => {
                self.directives()?;
                let token = self.peek()?;
                if !matches!(token.kind, Kind::DocumentStart) {
                    return fail(token.start, "did not find expected <document start>");
                }
                self.skip();
                self.states.push(State::DocumentEnd);
                self.state = State::DocumentContent;

                self.parse()
            }
            _ if implicit => {
                self.directives()?;
                self.states.push(State::DocumentEnd);
                self.state = State::BlockNode;

                self.parse()
            }
            _ => {
                self.directives()?;

                fail(self.peek()?.start, "did not find expected <document start>")
            }
        }
    }

    fn document_content(&mut self) -> Parsed {
        let token = self.peek()?;
        match token.kind {
            Kind::VersionDirective(..)
            | Kind::TagDirective(..)
            | Kind::DocumentStart
            | Kind::DocumentEnd
            | Kind::StreamEnd => {
                self.pop_state();

                empty(token.start)
            }
            _ => self.node(true, false),
        }
    }

    fn document_end(&mut self) -> Parsed {
        let token = self.peek()?;
        match token.kind {
            Kind::DocumentEnd => self.skip(),
            Kind::VersionDirective(..) | Kind::TagDirective(..) => {
                return fail(
                    token.start,
                    "did not find expected <document end> before directive",
                );
            }
            Kind::DocumentStart | Kind::StreamEnd => {}
            _ => return fail(token.start, "did not find expected <document start>"),
        }
        // Only the first document is read.
        self.state = State::End;

        Ok((Event::DocumentEnd, token.start.line))
    }

    fn directives(&mut self) -> Result<()> {
        let mut version = false;
        loop {
            let token = self.peek()?;
            match token.kind {
                Kind::VersionDirective(major, minor) => {
                    if version {
                        return fail(token.start, "found duplicate %YAML directive");
                    }
                    if (major, minor) != (1, 1) {
                        return fail(token.start, "found incompatible YAML document");
                    }
                    version = true;
                }
                Kind::TagDirective(handle, prefix) => {
                    if self.tag_directives.iter().any(|(h, _)| *h == handle) {
                        return fail(token.start, "found duplicate %TAG directive");
                    }
                    self.tag_directives.push((handle, prefix));
                }
                _ => break,
            }
            self.skip();
        }
        for (handle, prefix) in [("!", "!"), ("!!", "tag:yaml.org,2002:")] {
            if !self.tag_directives.iter().any(|(h, _)| h == handle) {
                self.tag_directives
                    .push((handle.to_owned(), prefix.to_owned()));
            }
        }

        Ok(())
    }

    fn node(&mut self, block: bool, indentless: bool) -> Parsed {
        let mut token = self.peek()?;
        if let Kind::Alias(name) = token.kind {
            self.pop_state();
            self.skip();

            return Ok((Event::Alias(name), token.start.line));
        }

        let start = token.start;
        let mut anchor = None;
        let mut tag_parts = None;
        match token.kind.clone() {
            Kind::Anchor(name) => {
                anchor = Some(name);
                self.skip();
                token = self.peek()?;
                if let Kind::Tag(handle, suffix) = token.kind.clone() {
                    tag_parts = Some((handle, suffix, token.start));
                    self.skip();
                    token = self.peek()?;
                }
            }
            Kind::Tag(handle, suffix) => {
                tag_parts = Some((handle, suffix, token.start));
                self.skip();
                token = self.peek()?;
                if let Kind::Anchor(name) = token.kind.clone() {
                    anchor = Some(name);
                    self.skip();
                    token = self.peek()?;
                }
            }
            _ => {}
        }

        let mut tag = None;
        if let Some((handle, suffix, mark)) = tag_parts {
            let full = if handle.is_empty() {
                suffix
            } else {
                let prefix = self.tag_directives.iter().find(|(h, _)| *h == handle);
                let full = prefix.map_or_else(String::new, |(_, p)| format!("{p}{suffix}"));
                if full.is_empty() {
                    return fail(mark, "found undefined tag handle");
                }

                full
            };
            tag = Some(full).filter(|t| !t.is_empty());
        }

        let start_event = |mapping, anchor, tag| Event::Start {
            mapping,
            anchor,
            tag,
        };

        if indentless && matches!(token.kind, Kind::BlockEntry) {
            self.state = State::IndentlessSequenceEntry;

            return Ok((start_event(false, anchor, tag), start.line));
        }
        match token.kind {
            Kind::Scalar(value, plain) => {
                self.pop_state();
                self.skip();

                Ok((
                    Event::Scalar {
                        anchor,
                        tag,
                        value,
                        plain,
                    },
                    start.line,
                ))
            }
            Kind::FlowSequenceStart => {
                self.state = State::FlowSequenceEntry { first: true };

                Ok((start_event(false, anchor, tag), start.line))
            }
            Kind::FlowMappingStart => {
                self.state = State::FlowMappingKey { first: true };

                Ok((start_event(true, anchor, tag), start.line))
            }
            Kind::BlockSequenceStart if block => {
                self.state = State::BlockSequenceEntry { first: true };

                Ok((start_event(false, anchor, tag), start.line))
            }
            Kind::BlockMappingStart if block => {
                self.state = State::BlockMappingKey { first: true };

                Ok((start_event(true, anchor, tag), start.line))
            }
            _ if anchor.is_some() || tag.is_some() => {
                self.pop_state();

                Ok((
                    Event::Scalar {
                        anchor,
                        tag,
                        value: String::new(),
                        plain: true,
                    },
                    start.line,
                ))
            }
            _ => fail(token.start, "did not find expected node content"),
        }
    }

    /// Takes the token that opens a collection.
    fn open(&mut self) -> Result<()> {
        let token = self.peek()?;
        self.marks.push(token.start);
        self.skip();

        Ok(())
    }

    fn close(&mut self, token: &Token) -> Parsed {
        self.pop_state();
        self.marks.pop();
        self.skip();

        Ok((Event::End, token.start.line))
    }

    fn block_sequence_entry(&mut self, first: bool) -> Parsed {
        if first {
            self.open()?;
        }
        let token = self.peek()?;
        match token.kind {
            Kind::BlockEntry => {
                let mark = token.end;
                self.skip();
                let next = self.peek()?;
                if matches!(next.kind, Kind::BlockEntry | Kind::BlockEnd) {
                    self.state = State::BlockSequenceEntry { first: false };

                    empty(mark)
                } else {
                    self.states.push(State::BlockSequenceEntry { first: false });

                    self.node(true, false)
                }
            }
            Kind::BlockEnd => self.close(&token),
            _ => fail(token.start, "did not find expected '-' indicator"),
        }
    }

    fn indentless_sequence_entry(&mut self) -> Parsed {
        let token = self.peek()?;
        if !matches!(token.kind, Kind::BlockEntry) {
            self.pop_state();

            return Ok((Event::End, token.start.line));
        }
        let mark = token.end;
        self.skip();
        let next = self.peek()?;
        if matches!(
            next.kind,
            Kind::BlockEntry | Kind::Key | Kind::Value | Kind::BlockEnd
        ) {
            self.state = State::IndentlessSequenceEntry;

            empty(mark)
        } else {
            self.states.push(State::IndentlessSequenceEntry);

            self.node(true, false)
        }
    }

    fn block_mapping_key(&mut self, first: bool) -> Parsed {
        if first {
            self.open()?;
        }
        let token = self.peek()?;
        match token.kind {
            Kind::Key => {
                let mark = token.end;
                self.skip();
                let next = self.peek()?;
                if matches!(next.kind, Kind::Key | Kind::Value | Kind::BlockEnd) {
                    self.state = State::BlockMappingValue;

                    empty(mark)
                } else {
                    self.states.push(State::BlockMappingValue);

                    self.node(true, true)
                }
            }
            Kind::Value => {
                self.state = State::BlockMappingValue;

                empty(token.start)
            }
            Kind::BlockEnd => self.close(&token),
            _ => fail(token.start, "did not find expected key"),
        }
    }

    fn block_mapping_value(&mut self) -> Parsed {
        let token = self.peek()?;
        if !matches!(token.kind, Kind::Value) {
            self.state = State::BlockMappingKey { first: false };

            return empty(token.start);
        }
        let mark = token.end;
        self.skip();
        let next = self.peek()?;
        if matches!(next.kind, Kind::Key | Kind::Value | Kind::BlockEnd) {
            self.state = State::BlockMappingKey { first: false };

            empty(mark)
        } else {
            self.states.push(State::BlockMappingKey { first: false });

            self.node(true, true)
        }
    }

    fn flow_sequence_entry(&mut self, first: bool) -> Parsed {
        if first {
            self.open()?;
        }
        let mut token = self.peek()?;
        if !matches!(token.kind, Kind::FlowSequenceEnd) {
            if !first {
                if !matches!(token.kind, Kind::FlowEntry) {
                    return fail(token.start, "did not find expected ',' or ']'");
                }
                self.skip();
                token = self.peek()?;
            }
            match token.kind {
                Kind::Key | Kind::Value => {
                    self.state = State::PairKey;
                    if matches!(token.kind, Kind::Key) {
                        self.skip();
                    }

                    return Ok((
                        Event::Start {
                            mapping: true,
                            anchor: None,
                            tag: None,
                        },
                        token.start.line,
                    ));
                }
                Kind::FlowSequenceEnd => {}
                _ => {
                    self.states.push(State::FlowSequenceEntry { first: false });

                    return self.node(false, false);
                }
            }
        }

        self.close(&token)
    }

    fn pair_key(&mut self) -> Parsed {
        let token = self.peek()?;
        if matches!(
            token.kind,
            Kind::Value | Kind::FlowEntry | Kind::FlowSequenceEnd
        ) {
            self.state = State::PairValue;

            empty(token.start)
        } else {
            self.states.push(State::PairValue);

            self.node(false, false)
        }
    }

    fn pair_value(&mut self) -> Parsed {
        let token = self.peek()?;
        if matches!(token.kind, Kind::Value) {
            self.skip();
            let next = self.peek()?;
            if !matches!(next.kind, Kind::FlowEntry | Kind::FlowSequenceEnd) {
                self.states.push(State::PairEnd);

                return self.node(false, false);
            }
        }
        self.state = State::PairEnd;

        empty(token.start)
    }

    fn flow_mapping_key(&mut self, first: bool) -> Parsed {
        if first {
            self.open()?;
        }
        let mut token = self.peek()?;
        if !matches!(token.kind, Kind::FlowMappingEnd) {
            if !first {
                if !matches!(token.kind, Kind::FlowEntry) {
                    return fail(token.start, "did not find expected ',' or '}'");
                }
                self.skip();
                token = self.peek()?;
            }
            match token.kind {
                Kind::Value => {
                    self.state = State::FlowMappingValue { empty: false };

                    return empty(token.start);
                }
                Kind::Key => {
                    self.skip();
                    let next = self.peek()?;
                    if matches!(
                        next.kind,
                        Kind::Value | Kind::FlowEntry | Kind::FlowMappingEnd
                    ) {
                        self.state = State::FlowMappingValue { empty: false };

                        return empty(next.start);
                    }
                    self.states.push(State::FlowMappingValue { empty: false });

                    return self.node(false, false);
                }
                Kind::FlowMappingEnd => {}
                _ => {
                    self.states.push(State::FlowMappingValue { empty: true });

                    return self.node(false, false);
                }
            }
        }

        self.close(&token)
    }

    fn flow_mapping_value(&mut self, is_empty: bool) -> Parsed {
        let token = self.peek()?;
        if is_empty && !matches!(token.kind, Kind::Value) {
            self.state = State::FlowMappingKey { first: false };

            return empty(token.start);
        }
        if matches!(token.kind, Kind::Value) {
            self.skip();
            let next = self.peek()?;
            if !matches!(next.kind, Kind::FlowEntry | Kind::FlowMappingEnd) {
                self.states.push(State::FlowMappingKey { first: false });

                return self.node(false, false);
            }
        }
        self.state = State::FlowMappingKey { first: false };

        empty(token.start)
    }
}
