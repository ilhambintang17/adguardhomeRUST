# agh-querylog handoff

Status: **WIP / partial scope 9**. In addition to bounded memory search, source now has a separate Go-line file store with append, manual rotation, active/previous file search, the 50,000-record cap, legacy reason decode, and a parser for `search`, repeated `reason`, `response_status`, pagination, and `older_than`. The latest additions have only passed `rustfmt`/diff checks because the coordinator's Cargo slot is assigned elsewhere; do not treat them as validated or as a replacement for `internal/querylog` yet.

## Evidence

- Go source packages passed `rtk proxy env TMPDIR=$PWD/rust/target/oracle-scope9-tmp GOCACHE=$PWD/rust/target/oracle-scope9-cache go test -count=1 ./internal/querylog ./internal/stats` (0.423 s / 0.089 s).
- Go oracle passed on the current scope-9 oracle source:
  `rtk proxy env TMPDIR=$PWD/rust/target/oracle-scope9-tmp GOCACHE=$PWD/rust/target/oracle-scope9-cache go test -count=1 ./rust/oracle/querylog ./rust/oracle/stats` (querylog 1.144 s; stats 1.319 s).
- The previous Rust source passed `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo fmt --manifest-path rust/Cargo.toml --all -- --check` and `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-querylog -p agh-stats` (5 querylog tests, 8 stats tests, doc tests). Current source adds six querylog tests and the `agh-json` dependency; those tests have not been compiled or run. Workspace, clippy, fuzz, and aarch64 checks remain open.
- The previous querylog source had 5 passing tests. Current source has 11 tests covering those cases plus legacy decode, HTTP criteria, rotation, file search/flush, and the 50,000-record cap. Current results are unverified; no direct comparison with `golden.jsonl` is wired yet.

## Known parity gaps

- `FileQueryLog::search` reads each file fully before scanning lines in reverse, so the 50,000-entry cap limits decoded/scanned records but not bytes read or temporary memory. Go uses a reverse chunk reader.
- `FileQueryLog::rotate_if_due` is manual, and `QueryLog::add_and_flush` is synchronous. Go schedules rotations and flushes asynchronously.
- Search by resolved client display name and the full HTTP JSON response are missing. `LogEntry` stores only fields needed by basic search; all legacy filtering response, DNS payload, and result rule fields are not decoded.
- `response_status` derives filtering status from `Reason`; Go also uses the persisted `Result.IsFiltered` bit, so cases where those disagree need an explicit field and oracle tests.
- The URL parser covers the fixed criteria and numeric fallback behavior, but IDNA alias search and all malformed parameter/error text cases remain open.
- `host_matches` implements only exact, `||domain^`, `*.domain`, and root matching; it is not the full `aghnet.IgnoreEngine`.
- Memory layout/record fields are simplified compared with Go's full `logEntry` and filtering result.

## Next work

Run the 11 current querylog tests as soon as the Cargo slot opens. Replace whole-file reads with a bounded reverse reader, add client lookup and `IsFiltered`, complete the public querylog response/config lifecycle, connect Rust outputs directly to Go golden cases, then run clippy, workspace tests, differential fuzzing, and the aarch64 check. Update this handoff with measured results after each step.
