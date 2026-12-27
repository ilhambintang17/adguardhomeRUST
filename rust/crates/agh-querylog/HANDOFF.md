# agh-querylog handoff

Status: **WIP / partial scope 9**. The crate currently implements bounded in-memory search, Go-line file append/read/rotation, a 50,000-record file scan cap, common legacy reason decoding, criteria parsing, `Result.IsFiltered` status behavior, and an optional client lookup adapter. It is not a complete replacement for `internal/querylog` or its HTTP handler.

## Latest evidence

- Focused Rust command passed on the current source: `rtk env TMPDIR="$PWD/rust/target/s9-cargo-tmp" RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh env CARGO_BUILD_JOBS=2 cargo test --manifest-path rust/Cargo.toml -p agh-querylog -p agh-stats`. `agh-querylog`: 14 passed; `agh-stats`: 10 passed; doc tests passed. This is focused coverage only; no claim for workspace, clippy, fuzz, or aarch64.
- Current Go oracle and source packages passed: `rtk env TMPDIR="$PWD/rust/target/s9-current-tmp" GOCACHE="$PWD/rust/target/s9-current-cache" go test -count=1 ./rust/oracle/querylog ./internal/querylog` (both PASS).
- `rustfmt` was run on the changed Rust source and tests before the focused Rust test. `git diff --check` passed at that checkpoint.
- Go public-path fixture `rotated_file_older_than_seek` verifies the older page when `older_than` lands on a rotated or active record. Rust's focused test verifies the rotated-row output for its fixture. The observable case passes; Rust scans rows in reverse while Go seeks to a timestamp, so algorithm differences are not considered a parity failure without an observable mismatch or measured performance failure.
- The HTTP oracle includes resolved client-name search, `IsFiltered`/reason disagreement, and generated response values including answer/original answer, DNSSEC, protocol, cache, upstream, client ID, elapsed time, result rule, and service name. These are Go oracle expectations; Rust does not yet model or serialize all those response fields.

## Remaining parity gaps

- Rust's `LogEntry` and `go_json_line` preserve only a subset of Go's record and filtering result. Full DNS answer, original answer, DNSSEC, protocol, cache, upstream, elapsed time, result rules, and service fields are not represented end to end.
- The client adapter supports display-name search and file-entry suppression for `ignore_query_log`; it does not implement the full Go client lookup, callback/cache semantics, WHOIS, or the HTTP response builder.
- Test coverage does not yet replay the complete Go oracle `golden.jsonl` through Rust. The fixed 50,000-row cap, full legacy decode matrix, malformed criteria/error text, IDNA alias behavior, and all HTTP status cases still need broader parity cases.
- File rotation and flushing remain synchronous/manual rather than Go's lifecycle. Reverse scan is bounded but is not the Go timestamp seek implementation.

## Next steps

Complete missing observable cases and model/serialization fields, then rerun focused tests in a granted Cargo slot. Finish the 600-second applicable differential fuzz, `fmt`, clippy `-D warnings`, workspace tests, and aarch64 check. Keep scope partial until review and all required evidence are recorded.
