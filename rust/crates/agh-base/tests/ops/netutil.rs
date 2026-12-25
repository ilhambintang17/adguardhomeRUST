use agh_base::idna::{self, Converted};

use crate::common::{Op, Outcome, Rng};

pub const NAMES: &[&str] = &[
    "example.org",
    "example.org.",
    "a.b.c.d.example.com",
    "bücher.example",
    "xn--bcher-kva.example",
    "пример.рф",
    "xn--e1afmkfd.xn--p1ai",
    "☃.net",
    "xn--n3h.net",
    "xn--",
    "xn--a",
    "xn--a-",
    "xn--99zzzzzzzzz",
    "xn--xn---epa",
    "",
    ".",
    "..",
    "a..b",
    "-a.b-",
    "_tcp._dns.example",
    "1.2.3.4",
    "localhost",
    "example.123",
    "\u{301}a.b",
    "ab\u{301}.c",
    "xn--zca",
    "日本語.jp",
    "xn--wgv71a119e.jp",
    "EXAMPLE.Org",
    "xn--1ch",
    "xn--lsa",
    "ẞ.ẞ",
    "a_b.c",
    "a b.c",
    "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijk.org",
    "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijkl.org",
];
pub const NAME_TOKENS: &[&str] = &[
    ".",
    "-",
    "_",
    "xn--",
    "a",
    "Z",
    "0",
    "9",
    "é",
    "ß",
    "\u{301}",
    "😀",
    "abcdefghijklmnopqrstuvwxyz",
    ".org",
    " ",
    "\0",
    "0123456789012345678901234567890123456789",
    "kva",
    "\u{fffd}",
];

fn random_name(rng: &mut Rng) -> Vec<u8> {
    let mut s = rng.mutate(NAMES, NAME_TOKENS);
    if rng.chance(40) {
        s = s.repeat(1 + rng.below(40));
    }

    s
}

fn converted((text, err): Converted<'_>) -> Outcome {
    let mut out = text.into_owned();
    out.push(b'|');
    out.extend(
        err.map_or("<nil>".to_owned(), |e| e.to_string())
            .into_bytes(),
    );

    Ok(out)
}

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "to_ascii",
            run: |a| converted(idna::to_ascii(&a[0])),
            random: |r| vec![random_name(r)],
        },
        Op {
            name: "to_unicode",
            run: |a| converted(idna::to_unicode(&a[0])),
            random: |r| vec![random_name(r)],
        },
    ]
}
