//! Compares the crate with the Go original on fixed and random inputs.
//!
//! `AGH_FUZZ_SECS` sets the time for random inputs and `AGH_FUZZ_SEED` the seed.
//! A difference is printed as a line that can be added to `cases/os.txt`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "the helpers of the test fail it, like the tests themselves"
)]

mod common;
mod ops;

#[test]
fn same_as_go() {
    common::compare("os", include_str!("cases/os.txt"), &ops::all());
}
