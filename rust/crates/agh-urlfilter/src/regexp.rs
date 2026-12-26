//! Translation of the Go regexp syntax used by filter rules.

use std::fmt::Write as _;

use regex::Regex;

use crate::pattern::regexp_builder;

/// Compiles a filter regexp. An invalid syntax is a rule that matches nothing.
pub fn compile_regexp(source: &[u8], case_sensitive: bool) -> Option<Regex> {
    let source = std::str::from_utf8(source).ok()?;
    let mut translator = Translator {
        rest: source,
        out: String::with_capacity(source.len()),
    };
    translator.translate()?;

    regexp_builder(&translator.out)
        .case_insensitive(!case_sensitive)
        .build()
        .ok()
}

struct Translator<'a> {
    rest: &'a str,
    out: String,
}

enum ClassAtom {
    Rune(u32),
    Group(String),
}

impl Translator<'_> {
    fn translate(&mut self) -> Option<()> {
        let mut quantified = false;
        let mut may_lazy = false;
        let mut outer = Vec::new();
        let mut earlier = 1_usize;
        let mut current = 1_usize;
        while let Some(ch) = self.next() {
            match ch {
                '\\' => self.escape_outside()?,
                '[' => self.class()?,
                '(' => {
                    if self.group()? {
                        outer.push(earlier.max(current));
                        earlier = 1;
                        current = 1;
                        quantified = false;
                    }
                    continue;
                }
                ')' => {
                    self.out.push(')');
                    current = current.max(earlier);
                    earlier = outer.pop()?;
                    quantified = false;
                    continue;
                }
                '*' | '+' | '?' => {
                    if quantified && (ch != '?' || !may_lazy) {
                        return None;
                    }
                    may_lazy = !quantified;
                    quantified = true;
                    self.out.push(ch);
                    continue;
                }
                '{' => {
                    if let Some(rep) = count(self.rest)? {
                        if quantified {
                            return None;
                        }
                        current *= rep.copies;
                        if current > 1000 {
                            return None;
                        }
                        self.out.push('{');
                        self.out.push_str(rep.spelling);
                        self.rest = rep.tail;
                        quantified = true;
                        may_lazy = true;
                        continue;
                    }
                    self.out.push_str(r"\{");
                }
                _ => {
                    if ch == '}' {
                        self.out.push('\\');
                    }
                    self.out.push(ch);
                }
            }

            quantified = false;
            earlier = earlier.max(current);
            current = 1;
        }

        outer.is_empty().then_some(())
    }

    fn next(&mut self) -> Option<char> {
        let next = self.rest.chars().next()?;
        self.rest = &self.rest[next.len_utf8()..];

        Some(next)
    }

    fn group(&mut self) -> Option<bool> {
        self.out.push('(');
        let Some(rest) = self.rest.strip_prefix('?') else {
            return Some(true);
        };
        self.rest = rest;
        if let Some(name) = rest.strip_prefix("P<").or_else(|| rest.strip_prefix('<')) {
            let (name, rest) = name.split_once('>')?;
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return None;
            }
            self.rest = rest;

            // Captures are discarded and Go permits duplicate capture names.
            self.out.push_str("?:");
            return Some(true);
        }

        let close = rest.find([':', ')'])?;
        let (flags, tail) = rest.split_at(close);
        if flags.is_empty() && tail.starts_with(')') {
            self.out.pop();
            self.rest = &tail[1..];
            return Some(false);
        }
        let (on, off) = flags.split_once('-').unwrap_or((flags, ""));
        let mut seen = [false; 4];
        if flags.ends_with('-') {
            return None;
        }
        for (part, negated) in [(on, false), (off, true)] {
            for flag in part.chars() {
                let i = "imsU".find(flag)?;
                seen[i] = !negated;
            }
        }
        self.out.push('?');
        for (i, flag) in "imsU".chars().enumerate() {
            if seen[i] {
                self.out.push(flag);
            }
        }
        if !off.is_empty() {
            self.out.push('-');
            for flag in "imsU".chars() {
                if off.contains(flag) {
                    self.out.push(flag);
                }
            }
        }
        self.rest = &tail[1..];
        self.out.push(char::from(tail.as_bytes()[0]));

        Some(tail.starts_with(':'))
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
            'Q' => {
                let (literal, rest) = self.rest.split_once(r"\E").unwrap_or((self.rest, ""));
                self.rest = rest;
                self.out.push_str(&regex::escape(literal));
            }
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
                        let ClassAtom::Rune(hi) = self.class_atom()? else {
                            return None;
                        };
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
