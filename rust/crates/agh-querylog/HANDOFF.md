# agh-querylog handoff

Status: **WIP / partial scope 9**. In addition to bounded memory search, source now has a separate Go-line file store with append, manual rotation, active/previous file search, the 50,000-record cap, legacy reason decode, and a parser for `search`, repeated `reason`, `response_status`, pagination, and `older_than`. The latest additions have only passed `rustfmt`/diff checks because the coordinator's Cargo slot is assigned elsewhere; do not treat them as validated or as a replacement for `internal/querylog` yet.

## Evidence

- Added `querylog_http_client_filter_matrix` to the Go oracle. It checks resolved client-name search, the filtering-status rules when `Reason` and `Result.IsFiltered` disagree, and generated HTTP answer/original-answer, AD, protocol, cache, upstream, client ID, and elapsed time. `ORACLE_REGEN=1 go test -count=1 ./rust/oracle/querylog` and then `go test -count=1 ./rust/oracle/querylog ./internal/querylog` pass (oracle 0.985 s; source 0.509 s). The Rust port is not validated yet; a focused Rust test is staged and currently needs `LogEntry.client_name` and `LogEntry.is_filtered` support.

- Go source packages passed `rtk proxy env TMPDIR=$PWD/rust/target/oracle-scope9-tmp GOCACHE=$PWD/rust/target/oracle-scope9-cache go test -count=1 ./internal/querylog ./internal/stats` (0.423 s / 0.089 s).
- Latest combined Go verification passed: `rtk proxy env TMPDIR=$PWD/rust/target/oracle-scope9-tmp GOCACHE=$PWD/rust/target/oracle-scope9-cache go test -count=1 ./rust/oracle/querylog ./rust/oracle/stats ./internal/querylog ./internal/stats` (oracle 1.042 s / 1.228 s; source 0.507 s / 0.128 s).
- Re-run after the reverse-reader and fixture cleanup passed the same combined command (oracle querylog 0.984 s, stats 1.219 s; source querylog 0.506 s, stats 0.110 s). Direct `rustfmt --edition 2024 --check` and `git diff --check` pass on the current worktree; Cargo has not verified the current Rust changes.
- Go oracle passed on the current scope-9 oracle source:
  `rtk proxy env TMPDIR=$PWD/rust/target/oracle-scope9-tmp GOCACHE=$PWD/rust/target/oracle-scope9-cache go test -count=1 ./rust/oracle/querylog ./rust/oracle/stats` (querylog 1.144 s; stats 1.319 s).
- Latest querylog-specific Go verification passed: `rtk env TMPDIR="$PWD/rust/target/s9-current-tmp" GOCACHE="$PWD/rust/target/s9-current-cache" go test -count=1 ./rust/oracle/querylog ./internal/querylog` (oracle 0.985 s; source 0.509 s). `rustfmt` on the newly edited Rust tests and `git diff --check` also pass. Cargo remains held by A1/A2; no current Rust test result is claimed.
- Added a public-path rotated-file/`older_than` oracle case and reran `rtk env TMPDIR="$PWD/rust/target/s9-current-tmp" GOCACHE="$PWD/rust/target/s9-current-cache" go test -count=1 ./rust/oracle/querylog ./internal/querylog`: PASS (oracle 0.897 s; source 0.452 s). Go returns an empty page when `older_than` equals the oldest row in `.1`, because the reverse reader reaches byte offset zero and returns EOF; Rust now has a focused parity test for that observed edge.
- Expanded the HTTP payload oracle to include a blocked-service result with `service_name` and a blocked result rule (`filter_list_id`, text). `ORACLE_REGEN=1 go test -count=1 ./rust/oracle/querylog` passes after regeneration (0.892 s); latest non-regeneration package/source run is still the 0.897 s / 0.452 s result above. Rust output parity for these extra fields remains open.
- The previous Rust source passed `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo fmt --manifest-path rust/Cargo.toml --all -- --check` and `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-querylog -p agh-stats` (5 querylog tests, 8 stats tests, doc tests). The branch now has 12 querylog tests and 10 stats tests; their new API/fixture expectations are test-first and remain uncompiled. Workspace, clippy, fuzz, and aarch64 checks remain open.

## Known parity gaps

- `FileQueryLog::search` now scans files backwards in 64 KiB chunks and rejects an individual line above 16 KiB, avoiding whole-file buffering. This implementation has only passed static formatting checks; Rust tests and parity comparison remain pending. `older_than` filters rows while scanning instead of seeking directly to the timestamp, and currently differs from Go at the oldest rotated-file boundary.
- `FileQueryLog::rotate_if_due` is manual, and `QueryLog::add_and_flush` is synchronous. Go schedules rotations and flushes asynchronously.
- The Go oracle now covers resolved client-name search and representative HTTP payload fields. Rust still lacks client display-name enrichment and full HTTP JSON output; `LogEntry` stores only fields needed for basic search, and DNS payload/result-rule response fields are not decoded.
- `response_status` still derives filtering status from `Reason`; the new Go oracle demonstrates cases where `Result.IsFiltered` changes the answer. Rust parity is pending until that bit is decoded and used.
- The URL parser covers the fixed criteria and numeric fallback behavior, but IDNA alias search and all malformed parameter/error text cases remain open.
- `host_matches` implements only exact, `||domain^`, `*.domain`, and root matching; it is not the full `aghnet.IgnoreEngine`.
- Memory layout/record fields are simplified compared with Go's full `logEntry` and filtering result.

## Next work

Run the 11 current querylog and 9 stats tests as soon as the Cargo slot opens. Add client lookup and `IsFiltered`, complete the public querylog response/config lifecycle, connect Rust outputs directly to Go golden cases, then run clippy, workspace tests, differential fuzzing, and the aarch64 check. Update this handoff with measured results after each step.
