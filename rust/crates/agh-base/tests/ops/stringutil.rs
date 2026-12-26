use agh_base::quote::{quote, quote_slice};
use agh_base::stringutil::{
    clone_slice_or_empty, contains_fold, filter_out, split_trimmed, split_trimmed_bytes,
    write_to_builder,
};

use crate::common::{Args, Op, Outcome, Rng};

/// Characters with special folding and spacing, and broken UTF-8.
const PIECES: &[&[u8]] = &[
    b"a",
    b"A",
    b"b",
    b"k",
    b"K",
    "\u{212a}".as_bytes(),
    b"s",
    b"S",
    "\u{17f}".as_bytes(),
    "ё".as_bytes(),
    "Ё".as_bytes(),
    "Σ".as_bytes(),
    "σ".as_bytes(),
    "ς".as_bytes(),
    b",",
    b" ",
    b"\t",
    b"\n",
    b"\x0b",
    b"\x0c",
    b"\r",
    "\u{85}".as_bytes(),
    "\u{a0}".as_bytes(),
    "\u{3000}".as_bytes(),
    "\u{200b}".as_bytes(),
    b"\x1c",
    b"#",
    "\u{fffd}".as_bytes(),
    b"\xff",
    b"\xe2",
    b"\x84",
    b"\xc2",
    b"::",
];

fn text(rng: &mut Rng, max: usize) -> Vec<u8> {
    let mut s = vec![];
    for _ in 0..rng.below(max + 1) {
        if rng.chance(20) {
            s.extend(rng.text());
        } else {
            s.extend_from_slice(PIECES[rng.below(PIECES.len())]);
        }
    }

    s
}

fn utf8_text(rng: &mut Rng) -> Vec<u8> {
    agh_base::bytestring::lossy(&text(rng, 4))
        .into_owned()
        .into_bytes()
}

fn contains_fold_op(a: &[Vec<u8>]) -> Outcome {
    Ok(contains_fold(&a[0], &a[1]).to_string().into_bytes())
}

fn split_trimmed_op(a: &[Vec<u8>]) -> Outcome {
    let res = quote_slice(&split_trimmed_bytes(&a[0], &a[1]));
    if let (Ok(s), Ok(sep)) = (std::str::from_utf8(&a[0]), std::str::from_utf8(&a[1])) {
        let as_str = quote_slice(&split_trimmed(s, sep));
        if as_str != res {
            return Err(format!("str {as_str} and bytes {res} differ").into_bytes());
        }
    }

    Ok(res.into_bytes())
}

fn filter_out_op(a: &[Vec<u8>]) -> Outcome {
    let res = filter_out(a, |s| s.is_empty() || s.starts_with(b"#"));

    Ok(quote_slice(&res).into_bytes())
}

fn clone_op(a: &[Vec<u8>]) -> Outcome {
    let items = match a.first() {
        Some(first) if first != b"__nil__" => a,
        _ => &[],
    };

    Ok(format!("false|{}", quote_slice(&clone_slice_or_empty(items))).into_bytes())
}

fn write_to_builder_op(a: &[Vec<u8>]) -> Outcome {
    let mut b = String::new();
    write_to_builder(&mut b, a.iter().map(|s| String::from_utf8_lossy(s)));

    Ok(quote(b).into_bytes())
}

fn random_contains(rng: &mut Rng) -> Args {
    let substr = text(rng, 3);
    let mut s = text(rng, 5);
    if rng.chance(2) {
        s.extend_from_slice(&substr);
        s.extend(text(rng, 2));
    }

    vec![s, substr]
}

fn random_split(rng: &mut Rng) -> Args {
    let seps: [&[u8]; 7] = [b",", b"", b" ", b"::", b"\n", b"a", b"\xff"];
    let sep = seps[rng.below(seps.len())].to_vec();

    vec![text(rng, 12), sep]
}

fn random_list(rng: &mut Rng) -> Args {
    (0..rng.below(5)).map(|_| text(rng, 3)).collect()
}

fn random_clone(rng: &mut Rng) -> Args {
    if rng.chance(5) {
        vec![b"__nil__".to_vec()]
    } else {
        random_list(rng)
    }
}

fn random_write(rng: &mut Rng) -> Args {
    (0..rng.below(5)).map(|_| utf8_text(rng)).collect()
}

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "stringutil_contains_fold",
            run: contains_fold_op,
            random: random_contains,
        },
        Op {
            name: "stringutil_split_trimmed",
            run: split_trimmed_op,
            random: random_split,
        },
        Op {
            name: "stringutil_filter_out",
            run: filter_out_op,
            random: random_list,
        },
        Op {
            name: "stringutil_clone_slice_or_empty",
            run: clone_op,
            random: random_clone,
        },
        Op {
            name: "stringutil_write_to_builder",
            run: write_to_builder_op,
            random: random_write,
        },
    ]
}
