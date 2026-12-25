# Handoff: agh-json (branch s1-json)

Not finished. s1-base is merged up to 2a7adb1a.

## State
Compared with Go by `tests/oracle.rs` and `rust/oracle/json` (6,999 fixed cases, 0 differences; 106 recorded server errors match):
- `scan`, `stream`, `reader`, `decode`, `structs`, `nilable`, `value`, `text`, `error`: fixed and random decode, `Token`, short reads, read errors.
- `encode`, `time`: about 2.1 million random encode cases in 45 s, 0 differences.
- `base_types`, `null_bool`, `msec`, and the JSON of `schedule`: only through the shapes in `tests/shapes`.

Written but never tested: `collections`, `location` (Local, `TZ`, `ZONEINFO`, error texts), `Weekly::contains`.

## Red
- `random_decode` passes in the default 3 s and fails with `AGH_FUZZ_SECS=45` (seed 1): one difference with calls `nddd` on `dnsforward.upstreamJSON`. Go keeps the elements that a shorter array cut off a slice in its spare capacity, and a later `Decode` into the same value merges into them. `Reader::leftovers` lives for one decode only. No handler in `internal/` was seen decoding twice into one value. Not decided: keep leftovers across calls, or stop generating repeated `d` calls and record the difference.
- `cargo clippy --all-targets -- -D warnings`: `module_inception` for `tests/shapes/shapes.rs`; rename the module (and its Go package).

## Next steps
1. Settle the two red points. Put the found input in `tests/cases/found.tsv` (shape, tab, document), which is still empty.
2. Write `rust/oracle/schedule/main.go`: LoadLocation names and errors, offsets, `contains`, Local with different `TZ`, UniqChecker, NullBool, `from_config`.
3. Port the Go tests of `internal/aghalg` and `internal/schedule` (also DST in Rome, validation), and useful ones of `encoding/json`.
4. Fuzz for 10 minutes. Add the imitated bugs to `rust/KNOWN_BUGS.md`; none of this crate are there yet.
5. fmt, clippy and tests for the workspace, a final commit, delete this file, then the report.

## Commands (in `rust/`)
    export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=3
    cargo test -p agh-json
    AGH_FUZZ_SECS=600 cargo test -p agh-json --test oracle -- --nocapture   # AGH_FUZZ_SEED changes the inputs

## Findings
- Go 1.27.5 here uses the v2 code (`v2_*.go`) with v1 options. Syntax is checked first; then only the first type error is returned while decoding goes on.
- Error paths use the member name of the input (`request.Hosts.0`). "Go struct field" is missing when the last part is a number. `.port_https` has no name because the handler decodes into a pointer to a pointer.
- Go's buffer sizes (64, then doubling) are imitated: a character split between reads changes messages.
- `UnmarshalText` of netip types stores the zero value on an error. `[]NullBool` is like `[]byte` in Go, so it is not in the shapes.
- `JSONTime` of the zero time overflows to -6795364578871.345. Shortest floats need the tie rule of `agh_base::strconv`.
- `UseNumber` also changes `any`, so the oracle sets it only for requests with tokens.
- `tests/cases/http.tsv` comes from `app-cases/http` without the 401, 404, 405, 415, 429 and `version.json` cases; the third column is the decode error at the end of the recorded body.
- `Value` recurses, so deep nesting can exhaust the stack. f32, `[]byte` decoding, `More`, and `DisallowUnknownFields` are left out as unused.
