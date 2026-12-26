use agh_base::Error;
use agh_base::duration::Duration;
use agh_base::error::join_all;
use agh_base::quote::quote;
use agh_base::strconv::Float;
use agh_base::validate::{self, Validate};

use super::{arg, int, random_int};
use crate::common::{Args, Op, Outcome, Rng};

const NAMES: &[&str] = &["v", "", "field.name", "a b", "имя", "x: y", "%d"];

fn name(a: &[u8]) -> &str {
    std::str::from_utf8(a).unwrap()
}

fn show(res: Result<(), Error>) -> String {
    match res {
        Ok(()) => "<nil>".to_owned(),
        Err(e) => quote(e.to_string()),
    }
}

fn all(results: [Result<(), Error>; 7]) -> Outcome {
    Ok(results.map(show).join("|").into_bytes())
}

macro_rules! ordered {
    ($n:expr, $v:expr, $min:expr, $max:expr, $empty:expr) => {
        all([
            validate::equal($n, $v, $min),
            validate::in_range($n, $v, $min, $max),
            validate::no_greater_than($n, $v, $max),
            validate::no_less_than($n, $v, $min),
            $empty,
            validate::not_negative($n, $v),
            validate::positive($n, $v),
        ])
    };
}

fn int_op(a: &[Vec<u8>]) -> Outcome {
    let n = name(&a[0]);
    let (v, min, max) = (int(&a[1]), int(&a[2]), int(&a[3]));

    ordered!(n, v, min, max, validate::not_empty(n, v))
}

fn float_op(a: &[Vec<u8>]) -> Outcome {
    let n = name(&a[0]);
    let float = |s: &[u8]| Float(f64::from_bits(name(s).parse().unwrap()));
    let (v, min, max) = (float(&a[1]), float(&a[2]), float(&a[3]));

    ordered!(n, v, min, max, validate::not_empty(n, v.0))
}

fn duration_op(a: &[Vec<u8>]) -> Outcome {
    let n = name(&a[0]);
    let (v, min, max) = (
        Duration(int(&a[1])),
        Duration(int(&a[2])),
        Duration(int(&a[3])),
    );

    ordered!(n, v, min, max, validate::not_empty(n, v.0))
}

fn str_op(a: &[Vec<u8>]) -> Outcome {
    let n = name(&a[0]);
    let (s1, s2) = (name(&a[1]), name(&a[2]));

    Ok([validate::equal(n, s1, s2), validate::not_empty(n, s1)]
        .map(show)
        .join("|")
        .into_bytes())
}

struct Item(Option<Error>);

impl Validate for Item {
    fn validate(&self) -> Result<(), Error> {
        self.0.clone().map_or(Ok(()), Err)
    }
}

fn misc_op(a: &[Vec<u8>]) -> Outcome {
    let n = name(&a[0]);
    let ptr = (a[1] == b"1").then_some(&1);
    let slice: Option<&[&str]> = match a[2].as_slice() {
        b"empty" => Some(&[]),
        b"some" => Some(&["x"]),
        _ => None,
    };

    let mut items = vec![];
    let mut errs = vec![];
    for (i, msg) in a[3..].iter().enumerate() {
        let item = Item((!msg.is_empty()).then(|| Error::msg(name(msg).to_owned())));
        validate::append(&mut errs, &format!("{n}.{i}"), &item);
        items.push(item);
    }

    Ok([
        validate::not_nil(n, ptr),
        validate::not_empty_slice(n, slice),
        join_all(errs),
        validate::slice(n, &items),
    ]
    .map(show)
    .join("|")
    .into_bytes())
}

fn random_name(rng: &mut Rng) -> Vec<u8> {
    rng.pick(NAMES).as_bytes().to_vec()
}

/// Numbers that are often equal to each other or close.
fn random_ints(rng: &mut Rng) -> Args {
    let base = random_int(rng);
    let mut args = vec![random_name(rng)];
    for _ in 0..3 {
        let v = match rng.below(3) {
            0 => base,
            1 => base.wrapping_add(rng.below(5) as i64 - 2),
            _ => random_int(rng),
        };
        args.push(arg(v));
    }

    args
}

fn random_floats(rng: &mut Rng) -> Args {
    let edges = [
        0.0,
        -0.0,
        1.0,
        -1.0,
        0.5,
        1e6,
        1e21,
        1e-7,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::MIN_POSITIVE,
        f64::MAX,
    ];
    let mut args = vec![random_name(rng)];
    for _ in 0..3 {
        let v = if rng.chance(3) {
            f64::from_bits(rng.u64())
        } else {
            edges[rng.below(edges.len())]
        };
        args.push(arg(v.to_bits()));
    }

    args
}

fn random_strs(rng: &mut Rng) -> Args {
    vec![random_name(rng), random_name(rng), random_name(rng)]
}

fn random_misc(rng: &mut Rng) -> Args {
    let mut args = vec![
        random_name(rng),
        arg(rng.below(2)),
        rng.pick(&["nil", "empty", "some"]).as_bytes().to_vec(),
    ];
    for _ in 0..rng.below(4) {
        args.push(random_name(rng));
    }

    args
}

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "validate_int",
            run: int_op,
            random: random_ints,
        },
        Op {
            name: "validate_float",
            run: float_op,
            random: random_floats,
        },
        Op {
            name: "validate_duration",
            run: duration_op,
            random: random_ints,
        },
        Op {
            name: "validate_str",
            run: str_op,
            random: random_strs,
        },
        Op {
            name: "validate_misc",
            run: misc_op,
            random: random_misc,
        },
    ]
}
