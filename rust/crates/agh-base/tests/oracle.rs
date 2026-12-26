//! Compares the crate with the Go original on fixed and random inputs.
//!
//! `AGH_FUZZ_SECS` sets the time for random inputs and `AGH_FUZZ_SEED` the seed.
//! A difference is printed as a line that can be added to `cases/base.txt`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "the helpers of the test fail it, like the tests themselves"
)]

mod common;
mod ops;

use std::fmt::Write as _;

use agh_base::{lower, quote};
use common::Oracle;

#[test]
fn same_as_go() {
    common::compare("base", include_str!("cases/base.txt"), &ops::all());
}

#[test]
fn all_runes_same_as_go() {
    const STEP: u32 = 0x4000;

    let mut go = Oracle::start("base");
    for lo in (0..0x11_0000).step_by(STEP as usize) {
        let mut got = String::new();
        for c in (lo..lo + STEP).filter_map(char::from_u32) {
            writeln!(
                got,
                "{:x} {:x} {:x} {:x} {}",
                c as u32,
                lower::rune_to_lower(c) as u32,
                lower::rune_to_upper(c) as u32,
                lower::simple_fold(c) as u32,
                quote::is_print(c),
            )
            .unwrap();
        }

        let args = [lo, lo + STEP].map(|n| n.to_string().into_bytes()).to_vec();
        let want = go.call(&[("rune_table", args)]).remove(0).unwrap();
        assert!(got.as_bytes() == want, "runes from {lo:x}");
    }
}
