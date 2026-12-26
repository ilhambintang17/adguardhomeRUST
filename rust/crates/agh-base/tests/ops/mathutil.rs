use agh_base::mathutil::bool_to_number;

use super::{arg, join};
use crate::common::{Op, Outcome, Rng};

fn bool_to_number_op(a: &[Vec<u8>]) -> Outcome {
    let cond = a[0] == b"1";

    Ok(join!(
        bool_to_number::<i64>(cond),
        bool_to_number::<u64>(cond),
        bool_to_number::<f64>(cond)
    ))
}

pub fn ops() -> Vec<Op> {
    vec![Op {
        name: "mathutil_bool_to_number",
        run: bool_to_number_op,
        random: |rng: &mut Rng| vec![arg(rng.below(2))],
    }]
}
