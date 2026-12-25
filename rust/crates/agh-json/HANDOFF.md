# Handoff: agh-json (branch s1-json)

Not finished. Paused before 10-minute fuzz completion.

## Completed
- Resolved `random_decode` `nddd` slice spare-capacity difference: changed `GoSlice<T>` in `src/nilable.rs` from `Nilable<Vec<T>>` to a dedicated struct (`buf: Option<Vec<T>>`, `len: usize`) with `Reader::go_slice` in `src/reader.rs` so cut-off slice elements remain in spare capacity across multiple `Decode`/`unmarshal` calls and nested slices, and `[]` resets spare capacity (`0`-cap empty slice) matching Go 1.27 `makeSliceArshaler`.
- Recorded the found `dnsforward.upstreamJSON` case in `tests/cases/found.tsv` and added the raw-byte `nddd` case (`fail: true`) to `tests/oracle.rs` (`fixed` now runs 7,003 cases).
- Fixed `clippy::module_inception` by renaming `tests/shapes/shapes.rs` -> `tests/shapes/extra.rs` and `rust/oracle/json/shapes/shapes.go` -> `rust/oracle/json/extra/extra.go` (`package extra`), updating `oracle.rs`, `tests/shapes/mod.rs`, `tests/cases/seeds.tsv`, and `rust/oracle/json/main.go`.
- Wrote `rust/oracle/schedule/main.go` and `tests/schedule.rs` differential oracle tests covering `Location::load` (names, `ZONEINFO`, errors, offsets, wall clock `at`), `Location::local` across `TZ` env values (via safe subprocesses), `Weekly::empty`/`full`/`from_config`/`contains` (including Rome DST), `NullBool`, `UniqChecker`, `coalesce_slice`, and `SortedMap`.
- Fixed `Location::load` in `src/location.rs` for `ZONEINFO` malformed TZif files: Go's `time.LoadLocation` (`zoneinfo.go:687`) shadows `err`, leaving `firstErr` nil on malformed `ZONEINFO` data and returning `"unknown time zone <name>"` instead of `"malformed time zone information"`, while falling back to system `SOURCES` when valid.
- Ported Go tests from `internal/aghalg` (`nullbool_test.go`, `sortedmap_test.go`) and `internal/schedule` (`schedule_internal_test.go` JSON, validation, `DayRange`, Rome DST `Contains`; YAML tests omitted as YAML is out of scope for `agh-json`) into `tests/schedule.rs`, and relevant `encoding/json` stdlib tests into `tests/stdlib.rs`.

## Verified (Last Observed)
- `cargo fmt --check`: passed (exit 0).
- `cargo clippy --workspace --all-targets -- -D warnings`: passed (exit 0, after final `cargo fmt -p agh-json`).
- `cargo test -p agh-json --test stdlib --test schedule -- --nocapture`: 10/10 passed in `schedule`, 13/13 passed in `stdlib`.
- `AGH_FUZZ_SECS=45 cargo test -p agh-json --test oracle -- --nocapture` (run after `nilable.rs`/`reader.rs`/`found.tsv`/`extra` edits, prior to adding `location.rs`/`schedule.rs`/`stdlib.rs`): 4/4 passed (`recorded_errors`, `fixed` 7,003 cases, `random_encode` 2,079,000 cases / 0 diffs, `random_decode` 626,000 cases / 0 diffs).
- `cargo check -p agh-json --target aarch64-unknown-linux-gnu`: passed (run prior to final `cargo fmt -p agh-json` on test files; `src/` unchanged since).
- `AGH_FUZZ_SECS=600 cargo test -p agh-json --test oracle -- --nocapture`: cancelled early on pause request after `recorded_errors` and `fixed` passed.

## Remaining / Next Steps
1. Run full 10-minute fuzzing: `AGH_FUZZ_SECS=600 cargo test -p agh-json --test oracle -- --nocapture` (never pipe to `tail`/`head`). Fix any discrepancies and append any found inputs to `tests/cases/found.tsv`.
2. Add imitated Go bugs from `agh-json` to `rust/KNOWN_BUGS.md` (slice spare capacity & `[]` reset, `ZONEINFO` `err` shadowing in `time.LoadLocation`, `TZif` v4 rejection, `JSONTime` zero-time `UnixNano` overflow & x86-64 `i64::MIN` float cast, `time.Parse` RFC3339 quirks, `netip` zero-on-error `UnmarshalText`, reader split-tail escape messages, etc.).
3. Run final checks: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `cargo check -p agh-json --target aarch64-unknown-linux-gnu`.
4. Update this `HANDOFF.md` to completed status and commit locally on `s1-json`.

## Commands (in `rust/`)
    export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=3
    cargo test -p agh-json
    AGH_FUZZ_SECS=600 cargo test -p agh-json --test oracle -- --nocapture

## Findings
- `EST5EDT` is absent from `/usr/share/zoneinfo` on this host: Go falls back to `$GOROOT/lib/time/zoneinfo.zip` (historical LMT/1940 transitions) while Rust uses `jiff`'s bundled database; timestamps from 2007+ match Go, pre-2007 differ when `/usr/share/zoneinfo/EST5EDT` is missing.
- Go `time.LoadLocation` (`zoneinfo.go:687`) shadows `err` inside `if z, err := LoadLocationFromTZData(...)`, unlike `loadLocation` (`zoneinfo_read.go:535`).
- Go 1.27 `UnmarshalTypeError.Error()` prints `"Go struct field "` whenever the last segment of `Field` is non-numeric (`PP.Ts.2.Y` -> `"Go struct field PP.Ts.2.Y"`), and omits `"Go struct field "` when the last segment is numeric (`".2"` at top-level slice).
