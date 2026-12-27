//! Values to YAML text: `representer.go`, `desolver.go`, and the parts of
//! `emitter.go` that they reach, with an indent of two spaces and a line width
//! of 80.

use agh_base::strconv::Float;

use super::resolve::{self, STR};
use super::value::Value;

const BEST_WIDTH: usize = 80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Style {
    Plain,
    Single,
    Double,
    Literal,
}

/// A represented node.
#[derive(Clone, Debug)]
pub(crate) enum Out {
    Scalar {
        binary: bool,
        value: String,
        style: Style,
    },
    Seq(Vec<Out>),
    Map(Vec<(Out, Out)>),
}

/// `^[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?$`.
fn is_base60_float(s: &str) -> bool {
    let s = s.strip_prefix(['+', '-']).unwrap_or(s);
    let (s, frac) = s.split_once('.').unwrap_or((s, ""));
    if !frac.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
        return false;
    }
    let mut parts = s.split(':');
    let head_ok = parts.next().is_some_and(|h| {
        h.starts_with(|c: char| c.is_ascii_digit())
            && h.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    });
    let mut groups = 0;
    for p in parts {
        let ok = match p.as_bytes() {
            [a] => a.is_ascii_digit(),
            [a, b] => (b'0'..=b'5').contains(a) && b.is_ascii_digit(),
            _ => false,
        };
        if !ok {
            return false;
        }
        groups += 1;
    }

    head_ok && groups > 0
}

fn is_old_bool(s: &str) -> bool {
    matches!(
        s,
        "y" | "Y"
            | "yes"
            | "Yes"
            | "YES"
            | "on"
            | "On"
            | "ON"
            | "n"
            | "N"
            | "no"
            | "No"
            | "NO"
            | "off"
            | "Off"
            | "OFF"
    )
}

fn literal_or_double(s: &str) -> Style {
    if s.len() >= 2 && s.chars().any(|c| !c.is_whitespace()) {
        Style::Literal
    } else {
        Style::Double
    }
}

impl Out {
    fn plain(value: impl Into<String>) -> Self {
        Self::Scalar {
            binary: false,
            value: value.into(),
            style: Style::Plain,
        }
    }

    pub fn str(s: impl AsRef<[u8]>) -> Self {
        let Ok(s) = std::str::from_utf8(s.as_ref()) else {
            let value = resolve::encode_base64(s.as_ref());
            let style = if value.contains('\n') {
                literal_or_double(&value)
            } else {
                Style::Plain
            };

            return Self::Scalar {
                binary: true,
                value,
                style,
            };
        };
        let style = if s.contains('\n') {
            literal_or_double(s)
        } else if is_base60_float(s)
            || is_old_bool(s)
            || s == "<<"
            // The desolver quotes what would be read as another type.
            || resolve::resolve("", s).is_ok_and(|(tag, _)| tag != STR)
        {
            Style::Double
        } else {
            Style::Plain
        };

        Self::Scalar {
            binary: false,
            value: s.to_owned(),
            style,
        }
    }

    pub fn null() -> Self {
        Self::plain("null")
    }

    pub fn bool(b: bool) -> Self {
        Self::plain(if b { "true" } else { "false" })
    }

    pub fn int(i: impl Into<i128>) -> Self {
        Self::plain(i.into().to_string())
    }

    /// A mapping with the fields of a structure.
    pub fn fields<const N: usize>(fields: [(&str, Self); N]) -> Self {
        Self::Map(fields.into_iter().map(|(k, v)| (Self::str(k), v)).collect())
    }
}

/// `keyList.Less` for two strings.
fn natural_less(a: &[u8], b: &[u8]) -> bool {
    let a: Vec<char> = String::from_utf8_lossy(a).chars().collect();
    let b: Vec<char> = String::from_utf8_lossy(b).chars().collect();
    let mut digits = false;
    for (i, (&x, &y)) in a.iter().zip(&b).enumerate() {
        if x == y {
            digits = x.is_numeric();
            continue;
        }
        match (x.is_alphabetic(), y.is_alphabetic()) {
            (true, true) => return x < y,
            (true, false) => return digits,
            (false, true) => return !digits,
            (false, false) => {}
        }
        let (mut an, mut bn) = (0_i64, 0_i64);
        if x == '0' || y == '0' {
            let leading = a
                .iter()
                .take(i)
                .rev()
                .take_while(|c| c.is_numeric())
                .any(|&c| c != '0');
            if leading {
                (an, bn) = (1, 1);
            }
        }
        let run = |s: &[char], mut n: i64| {
            let mut end = i;
            for &c in s.iter().skip(i).take_while(|c| c.is_numeric()) {
                n = n
                    .wrapping_mul(10)
                    .wrapping_add(i64::from(u32::from(c)) - i64::from(b'0'));
                end += 1;
            }

            (n, end)
        };
        let (an, ai) = run(&a, an);
        let (bn, bi) = run(&b, bn);
        if an != bn {
            return an < bn;
        }
        if ai != bi {
            return ai < bi;
        }

        return x < y;
    }

    a.len() < b.len()
}

/// `reflect.Kind` of the value of a key and its number, if it has one.
#[expect(clippy::cast_precision_loss, reason = "Go converts the same way")]
fn key_rank(v: &Value) -> (u8, Option<f64>) {
    match v {
        Value::Bool(b) => (1, Some(f64::from(u8::from(*b)))),
        Value::Int(i) => (2, Some(*i as f64)),
        Value::Uint(u) => (11, Some(*u as f64)),
        Value::Float(f) => (14, Some(*f)),
        Value::Null | Value::Seq(_) | Value::Map(_) | Value::AnyMap(_) => (20, None),
        Value::Str(_) => (24, None),
        Value::Time(_) => (25, None),
    }
}

fn key_less(a: &Value, b: &Value) -> bool {
    let ((ak, af), (bk, bf)) = (key_rank(a), key_rank(b));
    if let (Some(x), Some(y)) = (af, bf) {
        if x != y {
            return x < y;
        }
        if ak != bk {
            return ak < bk;
        }

        return match (a, b) {
            (Value::Bool(a), Value::Bool(b)) => !a & b,
            (Value::Int(a), Value::Int(b)) => a < b,
            (Value::Uint(a), Value::Uint(b)) => a < b,
            _ => false,
        };
    }
    match (a, b) {
        (Value::Str(a), Value::Str(b)) => natural_less(a, b),
        _ => ak < bk,
    }
}

/// A sort that doesn't require `less` to be a total order.  Short inputs are
/// sorted by insertion, as in Go.
fn sort<T: Copy>(items: &mut Vec<T>, less: &dyn Fn(T, T) -> bool) {
    if items.len() <= 12 {
        for i in 1..items.len() {
            let mut j = i;
            while j > 0
                && let (Some(&a), Some(&b)) = (items.get(j), items.get(j - 1))
                && less(a, b)
            {
                items.swap(j, j - 1);
                j -= 1;
            }
        }

        return;
    }
    let mut right = items.split_off(items.len() / 2);
    sort(items, less);
    sort(&mut right, less);
    let left = std::mem::take(items);
    let (mut i, mut j) = (0, 0);
    loop {
        match (left.get(i), right.get(j)) {
            (Some(&a), Some(&b)) if less(b, a) => {
                items.push(b);
                j += 1;
            }
            (Some(&a), _) => {
                items.push(a);
                i += 1;
            }
            (None, Some(&b)) => {
                items.push(b);
                j += 1;
            }
            (None, None) => break,
        }
    }
}

impl From<&Value> for Out {
    fn from(v: &Value) -> Self {
        match v {
            Value::Null => Self::null(),
            Value::Bool(b) => Self::bool(*b),
            Value::Int(i) => Self::int(*i),
            Value::Uint(u) => Self::int(*u),
            Value::Float(f) => Self::plain(match Float(*f).to_string() {
                s if s == "+Inf" => ".inf".to_owned(),
                s if s == "-Inf" => "-.inf".to_owned(),
                s if s == "NaN" => ".nan".to_owned(),
                s => s,
            }),
            Value::Str(s) => Self::str(s),
            Value::Time(t) => Self::plain(t.to_rfc3339_nano()),
            Value::Seq(items) => Self::Seq(items.iter().map(Self::from).collect()),
            Value::Map(map) => {
                let mut pairs: Vec<(&Vec<u8>, &Value)> = map.iter().collect();
                sort(&mut pairs, &|a, b| natural_less(a.0, b.0));

                Self::Map(
                    pairs
                        .into_iter()
                        .map(|(k, v)| (Self::str(k), Self::from(v)))
                        .collect(),
                )
            }
            Value::AnyMap(map) => {
                let mut pairs: Vec<&(Value, Value)> = map.iter().collect();
                sort(&mut pairs, &|a, b| key_less(&a.0, &b.0));

                Self::Map(
                    pairs
                        .into_iter()
                        .map(|(k, v)| match k {
                            // Go looks each sorted key up again, and finds
                            // nothing for a NaN.
                            Value::Float(f) if f.is_nan() => (Self::from(k), Self::null()),
                            _ => (Self::from(k), Self::from(v)),
                        })
                        .collect(),
                )
            }
        }
    }
}

const fn is_break(c: char) -> bool {
    matches!(c, '\r' | '\n' | '\u{85}' | '\u{2028}' | '\u{2029}')
}

const fn is_printable(c: char) -> bool {
    matches!(c, '\n' | ' '..='~' | '\u{a0}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}')
        && c != '\u{feff}'
}

struct Analysis {
    multiline: bool,
    plain_allowed: bool,
    single_allowed: bool,
    block_allowed: bool,
}

fn analyze(value: &str) -> Analysis {
    if value.is_empty() {
        return Analysis {
            multiline: false,
            plain_allowed: true,
            single_allowed: true,
            block_allowed: false,
        };
    }
    let mut indicators = value.starts_with("---") || value.starts_with("...");
    let (mut line_breaks, mut special, mut tabs) = (false, false, false);
    let (mut leading, mut trailing) = (false, false);
    let (mut break_space, mut space_break) = (false, false);
    let (mut previous_space, mut previous_break) = (false, false);
    let mut preceded_by_whitespace = true;

    let mut chars = value.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let next = chars.peek().map(|&(_, c)| c);
        let followed_by_whitespace = matches!(next, None | Some(' ' | '\t'));
        if i == 0 {
            indicators |= match c {
                '#' | ',' | '[' | ']' | '{' | '}' | '&' | '*' | '!' | '|' | '>' | '\'' | '"'
                | '%' | '@' | '`' => true,
                '?' | ':' | '-' => followed_by_whitespace,
                _ => false,
            };
        } else {
            indicators |= match c {
                ':' => followed_by_whitespace,
                '#' => preceded_by_whitespace,
                _ => false,
            };
        }
        if c == '\t' {
            tabs = true;
        } else if !is_printable(c) {
            special = true;
        }
        let last = next.is_none();
        if c == ' ' {
            leading |= i == 0;
            trailing |= last;
            break_space |= previous_break;
            previous_space = true;
            previous_break = false;
        } else if is_break(c) {
            line_breaks = true;
            leading |= i == 0;
            trailing |= last;
            space_break |= previous_space;
            previous_space = false;
            previous_break = true;
        } else {
            previous_space = false;
            previous_break = false;
        }
        preceded_by_whitespace = c == ' ' || c == '\t' || c == '\0' || is_break(c);
    }

    let broken = space_break || tabs || special;

    Analysis {
        multiline: line_breaks,
        plain_allowed: !(leading || trailing || break_space || broken || line_breaks || indicators),
        single_allowed: !(break_space || broken),
        block_allowed: !special,
    }
}

struct Emitter {
    out: String,
    column: usize,
    whitespace: bool,
    indention: bool,
    indent: i32,
    indents: Vec<i32>,
}

impl Emitter {
    fn put(&mut self, c: char) {
        self.out.push(c);
        self.column += 1;
    }

    fn put_break(&mut self) {
        self.out.push('\n');
        self.column = 0;
        self.indention = true;
    }

    /// Writes a character that ends a line.
    fn write_break(&mut self, c: char) {
        if c == '\n' {
            self.put_break();
        } else {
            self.out.push(c);
            self.column = 0;
            self.indention = true;
        }
    }

    fn write_indent(&mut self) {
        let indent = usize::try_from(self.indent).unwrap_or(0);
        if !self.indention || self.column > indent || (self.column == indent && !self.whitespace) {
            self.put_break();
        }
        while self.column < indent {
            self.put(' ');
        }
        self.whitespace = true;
    }

    fn indicator(&mut self, s: &str, need_space: bool, is_space: bool, is_indention: bool) {
        if need_space && !self.whitespace {
            self.put(' ');
        }
        for c in s.chars() {
            self.put(c);
        }
        self.whitespace = is_space;
        self.indention &= is_indention;
    }

    fn increase_indent(&mut self, flow: bool, in_sequence: bool) {
        self.indents.push(self.indent);
        self.indent = if self.indent < 0 {
            if flow { 2 } else { 0 }
        } else if in_sequence {
            // The indent after "- ".
            self.indent + 2
        } else {
            2 * ((self.indent + 2) / 2)
        };
    }

    fn decrease_indent(&mut self) {
        self.indent = self.indents.pop().unwrap_or(-1);
    }

    fn node(&mut self, node: &Out, in_sequence: bool, simple_key: bool) {
        match node {
            Out::Seq(items) if items.is_empty() => self.empty("[", "]"),
            Out::Map(pairs) if pairs.is_empty() => self.empty("{", "}"),
            Out::Seq(items) => {
                self.increase_indent(false, in_sequence);
                for item in items {
                    self.write_indent();
                    self.indicator("-", true, false, true);
                    self.node(item, true, false);
                }
                self.decrease_indent();
            }
            Out::Map(pairs) => {
                self.increase_indent(false, in_sequence);
                for (k, v) in pairs {
                    self.write_indent();
                    if is_simple_key(k) {
                        self.node(k, false, true);
                        self.indicator(":", false, false, false);
                    } else {
                        self.indicator("?", true, false, true);
                        self.node(k, false, false);
                        self.write_indent();
                        self.indicator(":", true, false, true);
                    }
                    self.node(v, false, false);
                }
                self.decrease_indent();
            }
            Out::Scalar {
                binary,
                value,
                style,
            } => self.scalar(*binary, value, *style, in_sequence, simple_key),
        }
    }

    fn empty(&mut self, open: &str, close: &str) {
        self.indicator(open, true, true, false);
        self.indicator(close, false, false, false);
    }

    fn scalar(
        &mut self,
        binary: bool,
        value: &str,
        mut style: Style,
        in_sequence: bool,
        simple_key: bool,
    ) {
        let a = analyze(value);
        if simple_key && a.multiline {
            style = Style::Double;
        }
        if style == Style::Plain && (!a.plain_allowed || value.is_empty() && simple_key) {
            style = Style::Single;
        }
        if style == Style::Single && !a.single_allowed {
            style = Style::Double;
        }
        if style == Style::Literal && (!a.block_allowed || simple_key) {
            style = Style::Double;
        }
        if binary {
            self.indicator("!!binary", true, false, false);
        }
        self.increase_indent(true, in_sequence);
        match style {
            Style::Plain => self.plain(value, !simple_key),
            Style::Single => self.single(value, !simple_key),
            Style::Double => self.double(value, !simple_key),
            Style::Literal => self.literal(value),
        }
        self.decrease_indent();
    }

    fn plain(&mut self, value: &str, allow_breaks: bool) {
        if !value.is_empty() && !self.whitespace {
            self.put(' ');
        }
        let mut spaces = false;
        let mut chars = value.chars().peekable();
        while let Some(c) = chars.next() {
            if c == ' ' {
                if allow_breaks && !spaces && self.column > BEST_WIDTH && chars.peek() != Some(&' ')
                {
                    self.write_indent();
                } else {
                    self.put(c);
                }
                spaces = true;
            } else {
                self.put(c);
                self.indention = false;
                spaces = false;
            }
        }
        if !value.is_empty() {
            self.whitespace = false;
        }
        self.indention = false;
    }

    fn single(&mut self, value: &str, allow_breaks: bool) {
        self.indicator("'", true, false, false);
        let (mut spaces, mut breaks) = (false, false);
        let mut chars = value.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            if c == ' ' {
                if allow_breaks
                    && !spaces
                    && self.column > BEST_WIDTH
                    && i > 0
                    && i < value.len() - 1
                    && chars.peek().map(|p| p.1) != Some(' ')
                {
                    self.write_indent();
                } else {
                    self.put(c);
                }
                spaces = true;
            } else if is_break(c) {
                if !breaks && c == '\n' {
                    self.put_break();
                }
                self.write_break(c);
                breaks = true;
            } else {
                if breaks {
                    self.write_indent();
                }
                if c == '\'' {
                    self.put('\'');
                }
                self.put(c);
                self.indention = false;
                spaces = false;
                breaks = false;
            }
        }
        self.indicator("'", false, false, false);
        self.whitespace = false;
        self.indention = false;
    }

    fn double(&mut self, value: &str, allow_breaks: bool) {
        // Go escapes everything if the value starts with a byte order mark.
        let bom = value.starts_with('\u{feff}');
        let mut spaces = false;
        self.indicator("\"", true, false, false);
        let mut chars = value.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            if !is_printable(c) || bom || is_break(c) || c == '"' || c == '\\' {
                self.escape(c);
                spaces = false;
            } else if c == ' ' {
                if allow_breaks
                    && !spaces
                    && self.column > BEST_WIDTH
                    && i > 0
                    && i < value.len() - 1
                {
                    self.write_indent();
                    if chars.peek().map(|p| p.1) == Some(' ') {
                        self.put('\\');
                    }
                } else {
                    self.put(c);
                }
                spaces = true;
            } else {
                self.put(c);
                spaces = false;
            }
        }
        self.indicator("\"", false, false, false);
        self.whitespace = false;
        self.indention = false;
    }

    fn escape(&mut self, c: char) {
        self.put('\\');
        let short = match c {
            '\0' => '0',
            '\u{7}' => 'a',
            '\u{8}' => 'b',
            '\t' => 't',
            '\n' => 'n',
            '\u{b}' => 'v',
            '\u{c}' => 'f',
            '\r' => 'r',
            '\u{1b}' => 'e',
            '"' => '"',
            '\\' => '\\',
            '\u{85}' => 'N',
            '\u{a0}' => '_',
            '\u{2028}' => 'L',
            '\u{2029}' => 'P',
            _ => {
                let v = u32::from(c);
                let hex = match v {
                    0..=0xff => format!("x{v:02X}"),
                    0x100..=0xffff => format!("u{v:04X}"),
                    _ => format!("U{v:08X}"),
                };
                for c in hex.chars() {
                    self.put(c);
                }

                return;
            }
        };
        self.put(short);
    }

    fn literal(&mut self, value: &str) {
        self.indicator("|", true, false, false);
        // An indentation hint is needed if the text starts with a blank.
        if value.trim_start_matches(is_break).starts_with([' ', '\t']) {
            let parent = self.indents.last().copied().filter(|&i| i > 0).unwrap_or(0);
            let indent = (self.indent - parent).clamp(1, 9);
            self.indent = parent + indent;
            self.indicator(&indent.to_string(), false, false, false);
        }
        let mut rev = value.chars().rev();
        let chomp = match (rev.next(), rev.next()) {
            (None, _) => "-",
            (Some(last), _) if !is_break(last) => "-",
            (_, None) => "+",
            (_, Some(prev)) if is_break(prev) => "+",
            _ => "",
        };
        if !chomp.is_empty() {
            self.indicator(chomp, false, false, false);
        }
        self.put_break();
        self.whitespace = true;
        let mut breaks = true;
        for c in value.chars() {
            if is_break(c) {
                self.write_break(c);
                breaks = true;
            } else {
                if breaks {
                    self.write_indent();
                }
                self.put(c);
                self.indention = false;
                breaks = false;
            }
        }
    }
}

fn is_simple_key(key: &Out) -> bool {
    match key {
        Out::Scalar { binary, value, .. } => {
            let tag = if *binary { "!!binary".len() } else { 0 };

            !analyze(value).multiline && tag + value.len() <= 128
        }
        Out::Seq(items) => items.is_empty(),
        Out::Map(pairs) => pairs.is_empty(),
    }
}

/// Encodes a document as `yaml.Encoder` does with `SetIndent(2)`.
pub(crate) fn encode(root: &Out) -> Vec<u8> {
    let mut e = Emitter {
        out: String::new(),
        column: 0,
        whitespace: true,
        indention: true,
        indent: -1,
        indents: Vec::new(),
    };
    e.node(root, false, false);
    e.write_indent();

    e.out.into_bytes()
}
