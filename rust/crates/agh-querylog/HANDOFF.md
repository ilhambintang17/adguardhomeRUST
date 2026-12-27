# agh-querylog handoff

Status: **WIP / partial scope 9**. The crate currently implements bounded in-memory search, Go-line file append/read/rotation, a 50,000-record file scan cap, common legacy reason decoding, criteria parsing, `Result.IsFiltered` status behavior, and an optional client lookup adapter. It is not a complete replacement for `internal/querylog` or its HTTP handler.

## Latest evidence

- The latest combined `agh-querylog`/`agh-stats` command predates the new between-row test. On current source, the focused pagination test passed with `rtk env TMPDIR="$PWD/rust/target/s9-pagination-tmp" RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-querylog --test core pagination_edge_cases_match_go_fallbacks -- --exact`: 1 passed, 0 failed, 14 filtered out. The between-row test remains unrun. No claim for package-wide, workspace, clippy, fuzz, or aarch64 checks.
- Current Go oracle and source packages passed: `rtk env TMPDIR="$PWD/rust/target/s9-current-tmp" GOCACHE="$PWD/rust/target/s9-current-cache" go test -count=1 ./rust/oracle/querylog ./internal/querylog` (both PASS).
- `rustfmt` was run on the changed Rust source and tests before the focused Rust test. `git diff --check` passed at that checkpoint.
- The pagination-edge table passed direct `rustfmt --edition 2024 --check` and `git diff --check`.
- Go public-path fixture `rotated_file_older_than_seek` verifies exact boundaries in active and rotated files and a timestamp between two rows. The between-row query returns all records older than the threshold. Rust's focused test now asserts exact and between-row boundaries in the rotated file, but remains unrun. Rust scans rows in reverse while Go seeks to a timestamp, so algorithm differences are not considered a parity failure without an observable mismatch or measured performance failure.
- The HTTP oracle includes resolved client-name search, `IsFiltered`/reason disagreement, and generated response values including answer/original answer, DNSSEC, protocol, cache, upstream, client ID, elapsed time, result rule, and service name. These are Go oracle expectations; Rust does not yet model or serialize all those response fields.
- `pagination_edge_cases_match_go_fallbacks` ports Go's negative offset, both-negative, integer overflow, and limit-plus-offset overflow expectations from `internal/querylog/http_internal_test.go::TestQuerylog_ParseSearchParams_pagination`. Its focused Rust test passed on current source; package-wide gates remain unrun.

## Remaining parity gaps

- Rust's `LogEntry` and `go_json_line` preserve only a subset of Go's record and filtering result. Full DNS answer, original answer, DNSSEC, protocol, cache, upstream, elapsed time, result rules, and service fields are not represented end to end.
- The client adapter supports display-name search and file-entry suppression for `ignore_query_log`; it does not implement the full Go client lookup, callback/cache semantics, WHOIS, or the HTTP response builder.
- Test coverage does not yet replay the complete Go oracle `golden.jsonl` through Rust. The fixed 50,000-row cap, full legacy decode matrix, malformed criteria/error text, IDNA alias behavior, and all HTTP status cases still need broader parity cases.
- File rotation and flushing remain synchronous/manual rather than Go's lifecycle. Reverse scan is bounded but is not the Go timestamp seek implementation.

## Next steps

Complete missing observable cases and model/serialization fields, then rerun focused tests in a granted Cargo slot. Finish the 600-second applicable differential fuzz, `fmt`, clippy `-D warnings`, workspace tests, and aarch64 check. Keep scope partial until review and all required evidence are recorded.
