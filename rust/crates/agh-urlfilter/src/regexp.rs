//! Translation of the Go regexp syntax used by filter rules.

use std::fmt::Write as _;

use regex::Regex;

use crate::pattern::regexp_builder;

/// Compiles a filter regexp. An invalid syntax is a rule that matches nothing.
pub fn compile_regexp(source: &[u8], case_sensitive: bool) -> Option<Regex> {
    let source = std::str::from_utf8(source).ok()?;
    let initial = Flags {
        i: !case_sensitive,
        m: false,
        s: false,
        u: false,
    };
    let mut translator = Translator {
        rest: source,
        out: String::with_capacity(source.len()),
        flags: initial,
        emitted: initial,
    };
    translator.translate(initial)?;

    regexp_builder(&translator.out)
        .case_insensitive(!case_sensitive)
        .build()
        .ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flags {
    i: bool,
    m: bool,
    s: bool,
    u: bool,
}

impl Flags {
    fn apply(mut self, flags: &str) -> Option<Self> {
        if flags.ends_with('-') {
            return None;
        }
        let (on, off) = flags.split_once('-').unwrap_or((flags, ""));
        for (part, value) in [(on, true), (off, false)] {
            for flag in part.chars() {
                match flag {
                    'i' => self.i = value,
                    'm' => self.m = value,
                    's' => self.s = value,
                    'U' => self.u = value,
                    _ => return None,
                }
            }
        }
        Some(self)
    }

    fn write_delta(self, from: Self, out: &mut String) {
        let pairs = [
            ('i', from.i, self.i),
            ('m', from.m, self.m),
            ('s', from.s, self.s),
            ('U', from.u, self.u),
        ];
        if pairs.iter().all(|&(_, a, b)| a == b) {
            return;
        }
        out.push_str("(?");
        for &(ch, a, b) in &pairs {
            if !a && b {
                out.push(ch);
            }
        }
        if pairs.iter().any(|&(_, a, b)| a && !b) {
            out.push('-');
            for &(ch, a, b) in &pairs {
                if a && !b {
                    out.push(ch);
                }
            }
        }
        out.push(')');
    }
}

struct GroupState {
    out_start: usize,
    saved_flags: Flags,
    entry_flags: Flags,
    earlier: usize,
}

enum GroupKind {
    Open {
        out_start: usize,
        saved_flags: Flags,
        entry_flags: Flags,
    },
    InlineFlags,
}

struct Translator<'a> {
    rest: &'a str,
    out: String,
    flags: Flags,
    emitted: Flags,
}

enum ClassAtom {
    Rune(u32),
    Group(String),
}

impl Translator<'_> {
    fn translate(&mut self, initial: Flags) -> Option<()> {
        let mut quantified = false;
        let mut may_lazy = false;
        let mut atom_quantified = false;
        let mut atom_start: Option<usize> = None;
        let mut outer: Vec<GroupState> = Vec::new();
        let mut earlier = 1_usize;
        let mut current = 1_usize;
        while let Some(ch) = self.next() {
            match ch {
                '\\' => {
                    if self.rest.starts_with('Q') {
                        self.rest = &self.rest[1..];
                        let (literal, rest) = self.rest.split_once(r"\E").unwrap_or((self.rest, ""));
                        self.rest = rest;
                        quantified = false;
                        may_lazy = false;
                        if !literal.is_empty() {
                            self.flush_flags();
                            for lit_ch in literal.chars() {
                                atom_start = Some(self.out.len());
                                atom_quantified = false;
                                self.push_escaped_char(lit_ch);
                                earlier = earlier.max(current);
                                current = 1;
                            }
                        }
                        continue;
                    }
                    self.flush_flags();
                    atom_start = Some(self.out.len());
                    atom_quantified = false;
                    self.escape_outside()?;
                }
                '[' => {
                    self.flush_flags();
                    atom_start = Some(self.out.len());
                    atom_quantified = false;
                    self.class()?;
                }
                '(' => {
                    match self.group()? {
                        GroupKind::Open {
                            out_start,
                            saved_flags,
                            entry_flags,
                        } => {
                            outer.push(GroupState {
                                out_start,
                                saved_flags,
                                entry_flags,
                                earlier: earlier.max(current),
                            });
                            earlier = 1;
                            current = 1;
                            quantified = false;
                            may_lazy = false;
                            atom_quantified = false;
                            atom_start = None;
                        }
                        GroupKind::InlineFlags => {
                            quantified = false;
                            may_lazy = false;
                        }
                    }
                    continue;
                }
                ')' => {
                    self.out.push(')');
                    let state = outer.pop()?;
                    current = current.max(earlier);
                    earlier = state.earlier;
                    self.flags = state.saved_flags;
                    self.emitted = state.saved_flags;
                    quantified = false;
                    may_lazy = false;
                    atom_quantified = false;
                    atom_start = Some(state.out_start);
                    continue;
                }
                '|' => {
                    self.out.push('|');
                    self.emitted = outer.last().map_or(initial, |s| s.entry_flags);
                    earlier = earlier.max(current);
                    current = 1;
                    quantified = false;
                    may_lazy = false;
                    atom_quantified = false;
                    atom_start = None;
                    continue;
                }
                '*' | '+' | '?' => {
                    let start = atom_start?;
                    if quantified && (ch != '?' || !may_lazy) {
                        return None;
                    }
                    if !quantified && atom_quantified {
                        self.out.insert_str(start, "(?:");
                        self.out.push(')');
                    }
                    may_lazy = !quantified;
                    quantified = true;
                    atom_quantified = true;
                    self.out.push(ch);
                    continue;
                }
                '{' => {
                    if let Some(rep) = count(self.rest)? {
                        let start = atom_start?;
                        if quantified {
                            return None;
                        }
                        current *= rep.copies;
                        if current > 1000 {
                            return None;
                        }
                        if atom_quantified {
                            self.out.insert_str(start, "(?:");
                            self.out.push(')');
                        }
                        self.out.push('{');
                        self.out.push_str(rep.spelling);
                        self.rest = rep.tail;
                        quantified = true;
                        may_lazy = true;
                        atom_quantified = true;
                        continue;
                    }
                    self.flush_flags();
                    atom_start = Some(self.out.len());
                    atom_quantified = false;
                    self.out.push_str(r"\{");
                }
                _ => {
                    self.flush_flags();
                    atom_start = Some(self.out.len());
                    atom_quantified = false;
                    if ch == '}' {
                        self.out.push('\\');
                    }
                    self.out.push(ch);
                }
            }

            quantified = false;
            may_lazy = false;
            earlier = earlier.max(current);
            current = 1;
        }

        outer.is_empty().then_some(())
    }

    fn flush_flags(&mut self) {
        if self.flags != self.emitted {
            self.flags.write_delta(self.emitted, &mut self.out);
            self.emitted = self.flags;
        }
    }

    fn push_escaped_char(&mut self, ch: char) {
        let mut buf = [0; 4];
        let s = ch.encode_utf8(&mut buf);
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            self.out.push('\\');
        }
        self.out.push_str(s);
    }

    fn next(&mut self) -> Option<char> {
        let next = self.rest.chars().next()?;
        self.rest = &self.rest[next.len_utf8()..];

        Some(next)
    }

    fn group(&mut self) -> Option<GroupKind> {
        let Some(rest) = self.rest.strip_prefix('?') else {
            self.flush_flags();
            let out_start = self.out.len();
            self.out.push('(');
            return Some(GroupKind::Open {
                out_start,
                saved_flags: self.flags,
                entry_flags: self.flags,
            });
        };
        self.rest = rest;
        if let Some(name) = rest.strip_prefix("P<").or_else(|| rest.strip_prefix('<')) {
            let (name, rest) = name.split_once('>')?;
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return None;
            }
            self.rest = rest;

            // Captures are discarded and Go permits duplicate capture names.
            self.flush_flags();
            let out_start = self.out.len();
            self.out.push_str("(?:");
            return Some(GroupKind::Open {
                out_start,
                saved_flags: self.flags,
                entry_flags: self.flags,
            });
        }

        let close = rest.find([':', ')'])?;
        let (flags, tail) = rest.split_at(close);
        let new_flags = self.flags.apply(flags)?;
        self.rest = &tail[1..];
        if tail.starts_with(')') {
            self.flags = new_flags;
            return Some(GroupKind::InlineFlags);
        }

        self.flush_flags();
        let out_start = self.out.len();
        let saved_flags = self.flags;
        if new_flags == self.emitted {
            self.out.push_str("(?:");
        } else {
            new_flags.write_delta(self.emitted, &mut self.out);
            self.out.pop();
            self.out.push(':');
        }
        self.flags = new_flags;
        self.emitted = new_flags;
        Some(GroupKind::Open {
            out_start,
            saved_flags,
            entry_flags: new_flags,
        })
    }

    fn escape_outside(&mut self) -> Option<()> {
        let ch = self.next()?;
        match ch {
            'A' | 'z' => {
                self.out.push('\\');
                self.out.push(ch);
            }
            'b' => self.out.push_str(r"(?-ui:\b)"),
            'B' => self.out.push_str(r"(?-ui:\B)"),
            _ => match self.escape_atom(ch)? {
                ClassAtom::Rune(r) => {
                    if char::from_u32(r).is_none() {
                        self.out.push_str(r"[\p{Any}&&[^\p{Any}]]");
                    } else {
                        append_rune(&mut self.out, r);
                    }
                }
                ClassAtom::Group(group) => self.out.push_str(&group),
            },
        }

        Some(())
    }

    fn escape_atom(&mut self, ch: char) -> Option<ClassAtom> {
        let n = match ch {
            'p' | 'P' => return self.property(ch == 'P').map(ClassAtom::Group),
            'w' => return Some(ClassAtom::Group("[A-Za-z0-9_]".into())),
            'W' => return Some(ClassAtom::Group("[^A-Za-z0-9_]".into())),
            'd' => return Some(ClassAtom::Group("[0-9]".into())),
            'D' => return Some(ClassAtom::Group("[^0-9]".into())),
            's' => return Some(ClassAtom::Group(r"[ \t\n\f\r]".into())),
            'S' => return Some(ClassAtom::Group(r"[^ \t\n\f\r]".into())),
            'a' => 7,
            'f' => 12,
            'n' => 10,
            'r' => 13,
            't' => 9,
            'v' => 11,
            'x' => {
                if let Some(rest) = self.rest.strip_prefix('{') {
                    let (digits, rest) = rest.split_once('}')?;
                    self.rest = rest;
                    hex(digits)?
                } else {
                    let digits = self.rest.get(..2)?;
                    self.rest = self.rest.get(2..)?;
                    hex(digits)?
                }
            }
            '0'..='7' => {
                let n = self
                    .rest
                    .bytes()
                    .take(2)
                    .take_while(|b| matches!(b, b'0'..=b'7'))
                    .count();
                if n == 0 && ch != '0' {
                    return None;
                }
                let val = self.rest.as_bytes()[..n]
                    .iter()
                    .fold(ch as u32 - 48, |val, b| val * 8 + u32::from(*b - b'0'));
                self.rest = &self.rest[n..];
                val
            }
            c if c.is_ascii() && !c.is_ascii_alphanumeric() => c as u32,
            _ => return None,
        };

        Some(ClassAtom::Rune(n))
    }

    fn property(&mut self, mut negated: bool) -> Option<String> {
        let first = self.next()?;
        let mut letter = [0; 4];
        let name = if first == '{' {
            let (name, rest) = self.rest.split_once('}')?;
            self.rest = rest;
            name
        } else {
            first.encode_utf8(&mut letter)
        };
        let name = if let Some(name) = name.strip_prefix('^') {
            negated = !negated;
            name
        } else {
            name
        };

        // Go's syntax admits category and script aliases but not the general
        // binary-property or "=" expressions of regex-syntax.
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-'))
        {
            return None;
        }
        let canonical: String = name
            .chars()
            .filter(|c| !matches!(c, ' ' | '_' | '-'))
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let group = match canonical.as_str() {
            "any" => "Any",
            "ascii" => "ASCII",
            "assigned" => "Assigned",
            _ => include_str!("unicode_properties.tsv")
                .lines()
                .find_map(|line| {
                    let (key, val) = line.split_once('\t')?;
                    (key == canonical).then_some(val)
                })?,
        };
        let sign = if negated { 'P' } else { 'p' };

        Some(format!(r"\{sign}{{{group}}}"))
    }

    fn class(&mut self) -> Option<()> {
        self.out.push('[');
        if let Some(rest) = self.rest.strip_prefix('^') {
            self.out.push('^');
            self.rest = rest;
        }
        let class_start = self.out.len();
        let mut first = true;
        while first || !self.rest.starts_with(']') {
            first = false;
            match self.class_atom()? {
                ClassAtom::Rune(lo) => {
                    let range = self.rest.strip_prefix('-').filter(|s| !s.starts_with(']'));
                    if let Some(rest) = range {
                        self.rest = rest;
                        let hi = self.class_range_end()?;
                        if lo > hi {
                            return None;
                        }
                        append_range(&mut self.out, lo, hi);
                    } else {
                        append_range(&mut self.out, lo, lo);
                    }
                }
                ClassAtom::Group(group) => self.out.push_str(&group),
            }
        }
        self.rest = &self.rest[1..];
        if self.out.len() == class_start {
            self.out.push_str(r"\p{Any}&&[^\p{Any}]");
        }
        self.out.push(']');

        Some(())
    }

    fn class_atom(&mut self) -> Option<ClassAtom> {
        match self.next()? {
            '\\' => {
                let ch = self.next()?;
                self.escape_atom(ch)
            }
            '[' if self.rest.starts_with(':') => {
                if let Some((name, rest)) = self.rest[1..].split_once(":]") {
                    let class = name.strip_prefix('^').unwrap_or(name);
                    if !matches!(
                        class,
                        "alnum"
                            | "alpha"
                            | "ascii"
                            | "blank"
                            | "cntrl"
                            | "digit"
                            | "graph"
                            | "lower"
                            | "print"
                            | "punct"
                            | "space"
                            | "upper"
                            | "word"
                            | "xdigit"
                    ) {
                        return None;
                    }
                    self.rest = rest;
                    Some(ClassAtom::Group(format!("[[:{name}:]]")))
                } else {
                    Some(ClassAtom::Rune('[' as u32))
                }
            }
            ch => Some(ClassAtom::Rune(ch as u32)),
        }
    }

    fn class_range_end(&mut self) -> Option<u32> {
        match self.next()? {
            '\\' => {
                let ch = self.next()?;
                match self.escape_atom(ch)? {
                    ClassAtom::Rune(r) => Some(r),
                    ClassAtom::Group(_) => None,
                }
            }
            ch => Some(ch as u32),
        }
    }
}

fn hex(digits: &str) -> Option<u32> {
    let mut val = 0_u32;
    if digits.is_empty() {
        return None;
    }
    for digit in digits.chars() {
        val = val.checked_mul(16)?.checked_add(digit.to_digit(16)?)?;
        if val > 0x10ffff {
            return None;
        }
    }

    Some(val)
}

fn append_range(out: &mut String, lo: u32, hi: u32) {
    for (start, end) in [(lo, hi.min(0xd7ff)), (lo.max(0xe000), hi)] {
        if start <= end {
            append_rune(out, start);
            if start != end {
                out.push('-');
                append_rune(out, end);
            }
        }
    }
}

fn append_rune(out: &mut String, ch: u32) {
    let _ = write!(out, r"\x{{{ch:x}}}");
}

struct Repeat<'a> {
    spelling: &'a str,
    tail: &'a str,
    copies: usize,
}

fn count(input: &str) -> Option<Option<Repeat<'_>>> {
    let Some((inside, rest)) = input.split_once('}') else {
        return Some(None);
    };
    let (min, max) = inside.split_once(',').unwrap_or((inside, inside));
    if !count_digits(min) || (!max.is_empty() && !count_digits(max)) {
        return Some(None);
    }
    let min: usize = min.parse().ok()?;
    let max = if max.is_empty() {
        min
    } else {
        max.parse().ok()?
    };
    if min > 1000 || max > 1000 || min > max {
        return None;
    }

    Some(Some(Repeat {
        spelling: &input[..inside.len() + 1],
        tail: rest,
        copies: max,
    }))
}

fn count_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}
