//! The functions that are compared, by module.

mod container;
mod hostsfile;
mod mathutil;
mod netip;
mod netutil;
mod stringutil;
mod text;
mod url;
mod validate;

use crate::common::{Op, Outcome, Rng};

pub fn all() -> Vec<Op> {
    [
        text::ops(),
        netip::ops(),
        netutil::ops(),
        url::ops(),
        mathutil::ops(),
        stringutil::ops(),
        validate::ops(),
        container::ops(),
        hostsfile::ops(),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Joins values like the oracle does.
macro_rules! join {
    ($($v:expr),+ $(,)?) => {
        [$(format!("{}", $v)),+].join("|").into_bytes()
    };
}
pub(crate) use join;

fn outcome<T, E: ToString>(res: Result<T, E>, show: impl FnOnce(T) -> Vec<u8>) -> Outcome {
    res.map(show).map_err(|e| e.to_string().into_bytes())
}

fn int(arg: &[u8]) -> i64 {
    std::str::from_utf8(arg).unwrap().parse().unwrap()
}

/// Numbers around the limits of types and small ones.
fn random_int(rng: &mut Rng) -> i64 {
    if rng.chance(4) {
        let edge = [0, i64::MAX, i64::MIN, 1 << 31, 1 << 32][rng.below(5)];

        edge.wrapping_add(rng.below(5) as i64 - 2)
    } else {
        let n = rng.number() as i64;

        if rng.chance(2) { n.wrapping_neg() } else { n }
    }
}

fn arg(v: impl ToString) -> Vec<u8> {
    v.to_string().into_bytes()
}
