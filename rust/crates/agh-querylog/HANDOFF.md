# agh-querylog handoff (scope 9, `internal/querylog`)

## Done

- Entry writing and the token decoder of `querylog.json`, the file seek of `qLogFile`/`qLogReader`, search over memory and files, rotation, clear, anonymizing, and the four routes.
- `tests/oracle.rs` against Go (`rust/oracle/querylog/diff`): search (also the fuzzer of the line parser), add, should_log, config. `tests/core.rs` and the unit tests of `file.rs`.
- Added a first-call GET of `/control/querylog/config` and an explicit-empty-list case to the Go differential oracle. At current WIP HEAD, the focused oracle passes with Go's initial `ignored: null` and preserves `[]` after an explicit empty PUT.
- Go test map: `rust/oracle/querylog/GO-TEST-MAP.md`.
- 600 s differential fuzz: 217600 random cases, seed 1798394810, 0 differences.
- Passed: fmt check, workspace clippy `-D warnings`, crate tests, aarch64 check.

## Public API

`QueryLog::{new, settings, should_log, add, flush, shutdown, clear, rotate, check_and_rotate, search, path, rotated_path}`, routes `handle_query_log(query)`, `handle_clear`, `handle_get_config`, `handle_put_config(body)` returning `Response{status, content_type, body}`; `Config`, `Settings`, `Client`, `Whois`, `AddParams`, `FilterResult`, `ResultRule`, `DnsRewriteResult`, `RewriteValue`, `LogEntry`, `SearchParams`, `SearchResult`, `validate_interval`, `anonymize_ip`.

## Adapter for `agh-dnsforward::deps::QueryLog`

- `should_log(host, qtype, qclass, ids)`: drop `qtype` and `qclass`.
- `add`: build `AddParams`; `client_proto` is `ClientProto::name()`; map `Reason` to its number (same order as Go), `Vec<u8>` `canon_name` and rule text to `String` (lossy), `IpAddr` to `agh_base::netip::Addr`. Log the `Err` text.
- `add` returns true when `flush` is due: call it outside the query path.
- The owner calls `check_and_rotate` at the start and every hour, `shutdown` at exit, and saves `settings()` after `handle_put_config` answers 200.
- Go anonymizes the address before both the log and the statistics: when `settings().anonymize_client_ip` is set, pass `anonymize_ip(ip)` to both.

## Kept Go behavior that looks wrong (candidates for KNOWN_BUGS)

- `older_than` between two records of one file returns no file records.
- `older_than` later than every record skips the newest one.
- Some broken `Rules` make Go panic; here the route answers 500.

## Differences and limits

- Rule text or `CanonName` that is not UTF-8 is written as a literal U+FFFD; Go writes the `\ufffd` escape. Both read back the same.
- Entries read from a file keep only the `Result` members that are shown or searched.
- Not tested: the number of client lookups, concurrent add/search/clear, write errors of a full disk, WHOIS members of `client_info` against Go.
- The initial nil-versus-empty config mismatch is fixed in the current WIP by carrying `ignored_nil` in the public `Config`. Scope12 must pass the original parsed nil-versus-empty state when it constructs this crate.

## Author checkpoint 2026-12-28

- Before the Rust lane opened, the Go baseline passed: `go test -count=1 ./rust/oracle/querylog ./internal/querylog ./rust/oracle/stats ./internal/stats` (19.107 s, 0.917 s, 3.205 s, 0.152 s respectively); matching `go vet` exited 0 with no diagnostics.

## Current author verification after `7f9409e` (2026-12-28)

- RED before the fix: `matches_go` reported 92 fixed cases, 0 random, seed 1, exactly one difference at `initial_config` (`ignored:null` in Go, `ignored:[]` in Rust).
- GREEN after the fix: `cargo test -p agh-querylog --test oracle matches_go -- --exact --nocapture` → 92 fixed + 2,000 random cases, seed 1, 0 differences (7.55 s).
- Combined `cargo test -p agh-querylog -p agh-stats --all-targets -- --test-threads=1` → PASS, exit 0: querylog 3 unit + 9 core + 1 oracle; stats 1 unit + 5 core + 3 oracle; example target 0 tests.
- These are author-run focused/package results. Coordinator reruns, final 600 s differential fuzz on this source, fmt/clippy/AArch64 checks after the API change, and independent review remain pending.

## Coordinator and review follow-up at `a6c81e47`

- Coordinator reran combined `cargo test -p agh-querylog -p agh-stats --all-targets -- --test-threads=1` on the latest Scope9 branch: PASS. Querylog had 3 unit + 9 core + 1 oracle tests; stats had 1 unit + 5 core + 3 oracle; example target had 0 tests. `matches_go` included the added stats nil PUT→GET case and the database two-way test.
- Independent review re-review returned MERGE for the nil PUT→GET evidence gap. Still pending: post-change 600 s querylog differential fuzz, fmt, clippy `-D warnings`, AArch64, and coordinator reruns of the focused author checks.
