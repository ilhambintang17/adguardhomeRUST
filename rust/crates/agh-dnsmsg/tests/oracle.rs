//! Compares the crate with `miekg/dns` on fixed and random inputs.
//!
//! `AGH_FUZZ_SECS` sets the time for random inputs and `AGH_FUZZ_SEED` the seed.
//! A difference is printed as a line that can be added to `cases/dnsmsg.txt`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "the helpers of the test fail it, like the tests themselves"
)]

#[path = "../../agh-base/tests/common/mod.rs"]
mod common;
mod ops;

#[test]
fn same_as_go() {
    common::compare("dnsmsg", include_str!("cases/dnsmsg.txt"), &ops::all());
}
