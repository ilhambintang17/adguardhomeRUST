# agh-querylog handoff (scope 9, `internal/querylog`)

## Done

- Entry writing and the token decoder of `querylog.json`, the file seek of `qLogFile`/`qLogReader`, search over memory and files, rotation, clear, anonymizing, and the four routes.
- `tests/oracle.rs` against Go (`rust/oracle/querylog/diff`): search (also the fuzzer of the line parser), add, should_log, config. `tests/core.rs` and the unit tests of `file.rs`.
- Added a first-call GET of `/control/querylog/config` to the Go differential oracle. Go returns `ignored: null` for the initial nil list; the Rust regression is present but has not run because the Cargo lane is held.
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
- P2 pending: initial GET config still serializes `ignored` as `[]`; the live Go oracle returns `null`. The RED comparison is queued; the production fix and all Rust gates remain pending.

## Author checkpoint 2026-12-28

- Before the Rust lane opened, the Go baseline passed: `go test -count=1 ./rust/oracle/querylog ./internal/querylog ./rust/oracle/stats ./internal/stats` (19.107 s, 0.917 s, 3.205 s, 0.152 s respectively); matching `go vet` exited 0 with no diagnostics.
- Direct Go differential oracle outputs confirm both wire states: initial nil `ignored` is JSON `null`; PUT with explicit `ignored: []` then GET returns `[]`. New Rust regression has not run yet; do not infer Rust parity from these Go results.
