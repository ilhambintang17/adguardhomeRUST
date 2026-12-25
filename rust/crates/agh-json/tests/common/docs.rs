//! Random JSON documents.

use super::common::Rng;

/// A JSON value.  Scalars and names are JSON text.
#[derive(Clone, Debug)]
pub enum Node {
    Scalar(Vec<u8>),
    Array(Vec<Node>),
    Object(Vec<(Vec<u8>, Node)>),
}

const SCALARS: &[&[u8]] = &[
    b"null",
    b"null",
    b"true",
    b"false",
    b"0",
    b"-0",
    b"1",
    b"-1",
    b"5",
    b"1.0",
    b"1.5",
    b"1e2",
    b"1E+2",
    b"1e-2",
    b"0.1",
    b"-0.000001",
    b"1e-7",
    b"127",
    b"128",
    b"-128",
    b"-129",
    b"255",
    b"256",
    b"32767",
    b"32768",
    b"-32769",
    b"65535",
    b"65536",
    b"70000",
    b"2147483647",
    b"2147483648",
    b"-2147483649",
    b"4294967295",
    b"4294967296",
    b"9223372036854775807",
    b"9223372036854775808",
    b"-9223372036854775808",
    b"-9223372036854775809",
    b"18446744073709551615",
    b"18446744073709551616",
    b"3.4028235e38",
    b"3.4028236e38",
    b"1e39",
    b"1e21",
    b"1e20",
    b"123456789012345678901234567890",
    b"1.7976931348623157e308",
    b"1e309",
    b"-1e400",
    b"5e-324",
    b"1e-400",
    b"0.30000000000000004",
    b"86400000",
    b"3600000",
    b"60000",
    b"-60000",
    b"1.5e9",
    b"9.3e12",
    b"-9.3e12",
    b"100000000000000000000",
    br#""""#,
    br#""a""#,
    br#""true""#,
    br#""null""#,
    br#""1""#,
    br#""x y""#,
    br#""<a&b>""#,
    br#""\u003c\/\\\"\b\f\n\r\t""#,
    br#""\u00e9\u20AC""#,
    br#""\ud83d\ude00""#,
    br#""\ud800""#,
    br#""\udc00x""#,
    br#""\ud800\ud800\udc00""#,
    br#""\ud800\u0041""#,
    br#""\u0000\u001f\u007f""#,
    br#""\u2028\u2029""#,
    "\"\u{2028}\u{2029}\u{7f}\u{85}\"".as_bytes(),
    "\"\u{e9}\u{20ac}\u{1f600}\"".as_bytes(),
    b"\"\xff\"",
    b"\"\xc3\"",
    b"\"a\xe2\x82b\"",
    b"\"\xed\xa0\x80\"",
    b"\"\xf0\x9f\x98\"",
    b"\"\xc0\x80\"",
    br#""~1/b""#,
    br#""192.0.2.1""#,
    br#""2001:db8::1""#,
    br#""fe80::1%eth0""#,
    br#""::ffff:192.0.2.1""#,
    br#""192.0.2.1:53""#,
    br#""[2001:db8::1]:53""#,
    br#""192.0.2.0/24""#,
    br#""2001:db8::/32""#,
    br#""192.0.2.0/33""#,
    br#""192.0.2""#,
    br#""1.2.3.4:99999""#,
    br#""auto""#,
    br#""dark""#,
    br#""2021-01-01T00:00:00Z""#,
    br#""2024-02-29T23:59:59.123456789+07:00""#,
    br#""2023-02-29T00:00:00Z""#,
    br#""2021-01-01T1:02:03,5-23:59""#,
    br#""2021-13-01T00:00:00Z""#,
    br#""9999-12-31T23:59:59Z""#,
    br#""0000-01-01T00:00:00Z""#,
    br#""UTC""#,
    br#""Europe/Rome""#,
    br#""Local""#,
    br#""Nope/Nope""#,
    br#""../x""#,
    br#""/etc/localtime""#,
    br#""aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#,
];

const NAMES: &[&[u8]] = &[
    br#""""#,
    br#""a""#,
    br#""A""#,
    br#""name""#,
    br#""NAME""#,
    br#""Name""#,
    br#""enabled""#,
    br#""\u0065nabled""#,
    "\"kelvin\u{17f}\"".as_bytes(),
    "\"\u{212a}elvins\"".as_bytes(),
    br#""a/b~c""#,
    br#""a.b""#,
    br#""0""#,
    br#""12""#,
    b"\"\xff\"",
    "\"\u{e9}\"".as_bytes(),
    br#""x\ny""#,
    br#""upper""#,
    br#""Upper""#,
    br#""UPPER""#,
    br#""last_one""#,
    br#""lastone""#,
];

/// Text that breaks a document in most places.
const JUNK: &[&[u8]] = &[
    b"{",
    b"}",
    b"[",
    b"]",
    b",",
    b":",
    b"\"",
    b"\\",
    b"'",
    b"+1",
    b"01",
    b"-",
    b"-a",
    b"1.",
    b"1.x",
    b".5",
    b"1e",
    b"1e+",
    b"1ex",
    b"0x1",
    b"tru",
    b"trux",
    b"fals",
    b"nul",
    b"nulll",
    b"NaN",
    b"Infinity",
    b"undefined",
    b"\\x",
    b"\\u12",
    b"\\u12g4",
    b"\\ud800\\u12",
    b"\\ud800\\",
    b"\\`",
    b"\\ ",
    b"\\\xff",
    b"\\u\xe2\x82\xac",
    b"\\\"",
    b"\x00",
    b"\n",
    b"\t",
    b"\x1f",
    b"\x7f",
    b"\x80",
    b"\xff",
    b"\xc3",
    b"\xe2\x82",
    b"\xf0\x9f\x98",
    "\u{e9}".as_bytes(),
    "\u{1f600}".as_bytes(),
    "\u{2028}".as_bytes(),
    "\u{feff}".as_bytes(),
    "\u{a0}".as_bytes(),
    b"/",
    b"//",
    b"/**/",
    b" ",
    b"\r\n",
    b"\x0b",
    b"null",
    b"\"x\"",
    b"{}",
    b"[]",
    b"0",
    b"{\"a\":",
    b",}",
    b",]",
    b":,",
    b"\"\xe2\x80\xa8",
    b"\\u000",
    b"\\ud83d\\ude00",
];

impl Node {
    /// Parses a valid document.
    pub fn parse(s: &[u8]) -> Self {
        let mut rest = s;
        let node = Self::parse_next(&mut rest);
        assert!(
            rest.trim_ascii().is_empty(),
            "bad document {}",
            s.escape_ascii()
        );

        node
    }

    fn parse_next(rest: &mut &[u8]) -> Self {
        *rest = rest.trim_ascii_start();
        match rest[0] {
            open @ (b'{' | b'[') => {
                let mut array = Vec::new();
                let mut object = Vec::new();
                loop {
                    *rest = rest[1..].trim_ascii_start();
                    if rest[0] == open + 2 {
                        break;
                    }
                    if open == b'{' {
                        let name = scalar(rest);
                        *rest = rest.trim_ascii_start().strip_prefix(b":").unwrap();
                        object.push((name, Self::parse_next(rest)));
                    } else {
                        array.push(Self::parse_next(rest));
                    }
                    *rest = rest.trim_ascii_start();
                    if rest[0] != b',' {
                        break;
                    }
                }
                *rest = &rest[1..];

                if open == b'{' {
                    Self::Object(object)
                } else {
                    Self::Array(array)
                }
            }
            _ => Self::Scalar(scalar(rest)),
        }
    }

    /// Returns a random value.  `names` are likely names of members.
    pub fn random(rng: &mut Rng, names: &[Vec<u8>], depth: usize) -> Self {
        match rng.below(if depth == 0 { 6 } else { 10 }) {
            0..6 => Self::Scalar(random_scalar(rng)),
            6 | 7 => Self::Array(
                (0..rng.below(4))
                    .map(|_| Self::random(rng, names, depth - 1))
                    .collect(),
            ),
            _ => Self::Object(
                (0..rng.below(5))
                    .map(|_| (random_name(rng, names), Self::random(rng, names, depth - 1)))
                    .collect(),
            ),
        }
    }

    /// Adds the names of all members to `names`.
    pub fn collect_names(&self, names: &mut Vec<Vec<u8>>) {
        match self {
            Self::Scalar(_) => {}
            Self::Array(a) => a.iter().for_each(|n| n.collect_names(names)),
            Self::Object(o) => {
                for (name, n) in o {
                    names.push(name.clone());
                    n.collect_names(names);
                }
            }
        }
    }

    /// Changes a random part.
    pub fn mutate(&mut self, rng: &mut Rng, names: &[Vec<u8>]) {
        let len = match self {
            Self::Scalar(_) => 0,
            Self::Array(a) => a.len(),
            Self::Object(o) => o.len(),
        };
        if rng.one_in(len.min(4) + 2) {
            *self = Self::random(rng, names, 2);

            return;
        }

        match self {
            Self::Scalar(s) => *s = random_scalar(rng),
            Self::Array(a) => match rng.below(8) {
                0 => a.push(Self::random(rng, names, 2)),
                1 if len > 0 => a.truncate(rng.below(len)),
                2 if len > 0 => a.push(a[rng.below(len)].clone()),
                _ if len > 0 => a[rng.below(len)].mutate(rng, names),
                _ => a.push(Self::random(rng, names, 1)),
            },
            Self::Object(o) => match rng.below(10) {
                0 => o.push((random_name(rng, names), Self::random(rng, names, 2))),
                1 if len > 0 => _ = o.remove(rng.below(len)),
                // The same member once more, with other contents.
                2 | 3 if len > 0 => {
                    let mut member = o[rng.below(len)].clone();
                    if rng.one_in(2) {
                        member.1.mutate(rng, names);
                    }
                    if rng.one_in(3) {
                        change_case(rng, &mut member.0);
                    }
                    o.push(member);
                }
                4 if len > 0 => {
                    let i = rng.below(len);
                    change_case(rng, &mut o[i].0);
                }
                _ if len > 0 => o[rng.below(len)].1.mutate(rng, names),
                _ => o.push((random_name(rng, names), Self::random(rng, names, 1))),
            },
        }
    }

    /// Appends the text of the value with random spaces.
    pub fn write(&self, rng: &mut Rng, spaces: bool, out: &mut Vec<u8>) {
        let space = |rng: &mut Rng, out: &mut Vec<u8>| {
            if spaces && rng.one_in(3) {
                out.push(*rng.pick(b" \t\r\n"));
            }
        };

        space(rng, out);
        match self {
            Self::Scalar(s) => out.extend_from_slice(s),
            Self::Array(a) => {
                out.push(b'[');
                for (i, n) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    n.write(rng, spaces, out);
                }
                space(rng, out);
                out.push(b']');
            }
            Self::Object(o) => {
                out.push(b'{');
                for (i, (name, n)) in o.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    space(rng, out);
                    out.extend_from_slice(name);
                    space(rng, out);
                    out.push(b':');
                    n.write(rng, spaces, out);
                }
                space(rng, out);
                out.push(b'}');
            }
        }
        space(rng, out);
    }
}

/// Reads a scalar or a name.
fn scalar(rest: &mut &[u8]) -> Vec<u8> {
    let len = if rest[0] == b'"' {
        let mut i = 1;
        while rest[i] != b'"' {
            i += if rest[i] == b'\\' { 2 } else { 1 };
        }

        i + 1
    } else {
        rest.iter()
            .position(|b| b" \t\r\n,:]}".contains(b))
            .unwrap_or(rest.len())
    };
    let (s, tail) = rest.split_at(len);
    *rest = tail;

    s.to_vec()
}

fn random_scalar(rng: &mut Rng) -> Vec<u8> {
    match rng.below(12) {
        0 => (rng.next() as i64 >> rng.below(64))
            .to_string()
            .into_bytes(),
        1 => {
            let f = f64::from_bits(rng.next());

            if f.is_finite() {
                format!("{f:e}")
            } else {
                f64::MAX.to_string()
            }
            .into_bytes()
        }
        2 => {
            let ms = rng.below(1441) * 60_000;

            ms.to_string().into_bytes()
        }
        _ => rng.pick(SCALARS).to_vec(),
    }
}

fn random_name(rng: &mut Rng, names: &[Vec<u8>]) -> Vec<u8> {
    if names.is_empty() || rng.one_in(4) {
        rng.pick(NAMES).to_vec()
    } else {
        let mut name = rng.pick(names).clone();
        if rng.one_in(6) {
            change_case(rng, &mut name);
        }

        name
    }
}

fn change_case(rng: &mut Rng, name: &mut Vec<u8>) {
    if rng.one_in(3) {
        if !name.contains(&b'\\') {
            name.make_ascii_uppercase();
        }

        return;
    }

    // Changing an escape sequence could break the document.
    let i = rng.below(name.len());
    if name.contains(&b'\\') {
        return;
    }
    match name[i] {
        b's' if rng.one_in(2) => _ = name.splice(i..=i, "\u{17f}".bytes()),
        b'k' if rng.one_in(2) => _ = name.splice(i..=i, "\u{212a}".bytes()),
        b'_' => _ = name.remove(i),
        c if c.is_ascii_alphabetic() => name[i] ^= 0x20,
        _ => {}
    }
}

/// Breaks the text of a document.
pub fn damage(rng: &mut Rng, doc: &mut Vec<u8>) {
    let i = rng.below(doc.len() + 1);
    match rng.below(8) {
        0 => doc.truncate(i),
        1 if i < doc.len() => _ = doc.remove(i),
        2 if i < doc.len() => doc[i] = rng.next() as u8,
        3 if i < doc.len() => doc[i] = *rng.pick(b"{}[],:\"\\ 0a-.eEtfn\n"),
        4 if i < doc.len() => {
            let junk = rng.pick(JUNK);
            doc.splice(i..=i, junk.iter().copied());
        }
        5 if i < doc.len() => {
            let end = (i + rng.below(8)).min(doc.len());
            doc.drain(i..end);
        }
        _ => {
            let junk = rng.pick(JUNK);
            doc.splice(i..i, junk.iter().copied());
        }
    }
}

/// Returns random tokens without any structure.
pub fn token_soup(rng: &mut Rng) -> Vec<u8> {
    let mut doc = Vec::new();
    for _ in 0..rng.below(12) {
        match rng.below(6) {
            0 => doc.extend_from_slice(rng.pick(JUNK)),
            1 => doc.extend(random_scalar(rng)),
            2 => doc.extend_from_slice(rng.pick(NAMES)),
            _ => doc.push(*rng.pick(b"{}[],:,:\"")),
        }
        if rng.one_in(4) {
            doc.push(b' ');
        }
    }

    doc
}

/// Returns random text for a string.
pub fn text(rng: &mut Rng) -> Vec<u8> {
    let mut s = Vec::new();
    for _ in 0..rng.below(20) {
        match rng.below(6) {
            0 => s.push(rng.next() as u8),
            1 => s.extend_from_slice(rng.pick(JUNK)),
            2 => {
                let c = char::from_u32(rng.below(0x11_0000) as u32).unwrap_or('\u{2028}');
                s.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
            3 => s.push(rng.below(0x20) as u8),
            _ => s.push(b' ' + rng.below(95) as u8),
        }
    }

    s
}
