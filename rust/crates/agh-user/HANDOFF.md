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

- A saved session key shorter than 16 bytes panics in Go with `cannot convert slice with length 1 to array or pointer to array with length 16`; Rust returns a recoverable loading error with that detail. This is retained as a safety exception because malformed persisted data should not terminate the Rust process. The exact Go panic was reproduced with a one-byte key, and the Rust integration assertion passes.
- Go bcrypt salt fields ignore CR/LF. `tests/users.rs::bcrypt_salt_linebreaks_match_go` now covers 0, 4, 8, 12, 16, and 20 ignored bytes, yielding decoded salt lengths 16, 13, 10, 7, 4, and 1. Go `CompareHashAndPassword` accepted every fixture in the Go-only generator; the expanded Rust differential test has not yet been rerun.

## Current follow-up

- `tests/users.rs::cross_read_write` is the Rust cross-read/write test for Go-written and Rust-written session databases. The Go-test map was stale and omitted it; the `agh-user --all-targets` rerun passes it.
- Context7 had no result for the RustCrypto Blowfish crate or the Go Blowfish API query. The coordinator authorized the direct `blowfish = "=0.10.0"` dependency, which is used for Go-compatible variable-length decoded salts. The unused `bcrypt.workspace` dependency was removed; do not edit Cargo.lock here.
- The Go-only probe output is `salt=746869727465656e6279746521 saltField="bEfnalPjX\r\n\r\nU3gcVPjGO" hash="$2a$04$bEfnalPjX\r\n\r\nU3gcVPjGOyHSNWDkUobIAlOxdYZlR3DXBKsLTVM6" len=60 go=true`. The targeted `go test -count=1 ./rust/oracle/config -run '^TestSessionLoadPruningOracle$'` passes. A broad Go run had two unrelated `127.0.0.1:0` permission failures in `TestAghnetLocalOracle` and `TestHomeConfigOracle`; `internal/aghuser` passed.
- The 600-second bcrypt differential run before the expanded fixture set passed 489,576 cases with 221,869 accepted in 601.28 seconds. A fresh post-change fuzz and package gates are still required; the coordinator is currently running another scope's focused Cargo tests.
