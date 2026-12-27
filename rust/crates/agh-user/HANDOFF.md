# agh-user

`internal/aghuser`: web users, bcrypt passwords, and sessions stored in `sessions.db` using `agh-bbolt`.

## A2 changes

- Bcrypt verification matches Go for a no-minor `$2$` hash with one trailing byte and for a NUL minor byte.
- `Session` debug output redacts its session token.
- Regression tests were run red before the fixes and green afterward.

## Verification on A2 worktree

- `cargo test -p agh-user`: passed, 9 integration tests, including Go bcrypt/session corpora and the new redaction/trailing-byte tests.
- Differential fuzz passed with 0 mismatches: bcrypt 602.15 s; session records 601.50 s.
- `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`: passed.
- `cargo test --workspace`: stopped in unrelated `agh-dnscrypt` tests; 7 local UDP/TCP bind/connect cases failed with `Operation not permitted`. `agh-base` and `agh-bbolt` tests preceding that point passed.
- `cargo check --target aarch64-unknown-linux-gnu`: blocked because `aws-lc-sys` could not find `aarch64-linux-gnu-gcc`.

## Known differences

- A saved session key shorter than 16 bytes produces a Rust error with Go's panic text; Go itself panics.
- A bcrypt salt containing a newline is rejected by Rust.
