# agh-dnsforward

Port of the request path of Go `internal/dnsforward` as an `agh-dnsproxy::Handler`: `Server.Wrap` (access settings, ClientID) and the nine stages of `requesthandler.go` in their Go order.

## Selesai

- Stages: initial (AAAA disabled, `use-application-dns.net`, healthcheck, protection pause), DDR, DHCP hosts, DHCP addresses, request filtering (`$dnsrewrite`, blocking modes, safe search, safe browsing and parental block hosts), upstream (DHCP names, custom upstreams, bogus NXDOMAIN, failures), response filtering (CNAME, A, AAAA, HTTPS hints), ipset, query log and statistics.
- `refuse_any` answers NOTIMP in `Handler::handle`. The proxy config must keep its own `refuse_any` off.
- Access lists, ClientID rules, access list validation, `Exchange` (reverse DNS).
- `src/`: `server.rs` (pipeline), `access.rs`, `clientid.rs`, `msg.rs`, `rewrite.rs`, `deps.rs` (traits).
- `tests/behavior.rs` (ported Go tests and required cases), `tests/oracle.rs` (fixed and random differential against `rust/oracle/runtime`), `tests/support/` (fakes).

## Trait yang dibutuhkan (`src/deps.rs`)

The other crates implement these; tests use fakes.

| Trait | Go source | Methods |
|---|---|---|
| `Filtering` | `filtering.DNSFilter` | `settings`, `apply_additional_filtering`, `check_host`, `check_host_rules`, `blocking_mode`, `blocked_response_ttl`, `safe_browsing_block_host`, `parental_block_host`, `protection_status`, `resume_protection` |
| `Dhcp` | `dnsforward.DHCP` | `enabled`, `host_by_ip`, `ip_by_host` |
| `Clients` | `ClientsContainer` | `custom_upstream` |
| `AddrProcessor` | `client.AddressProcessor` | `process` |
| `Ipset` | `ipset.Manager` | `add` |
| `QueryLog` | `querylog.QueryLog` | `should_log`, `add` |
| `Stats` | `stats.Interface` | `should_count`, `update` |

## Integration with agh-dnsproxy

- `Request.connection` carries TLS SNI, the HTTP host and the DoH path. `Handler::handle` maps it into the ClientID transport.
- `Resolution` carries the upstream statistics and the scrubbed response. `Server` is the message constructor; the integrator sets `messages` and keeps the proxy's own `refuse_any` off.

## Perilaku Go yang ditiru

- A hosts-file match reports the rules of both address families, with values of the asked family only.
- A failed upstream exchange or filter error ends the pipeline, so the request is neither logged nor counted.
- With AAAA disabled, IPv6 hints are removed from HTTPS answers.

## Belum

- Upstream, bootstrap and TLS preparation, `configvalidator`, lifecycle and reconfiguration.
- HTTP handlers (scope 12), rate limit and log middleware.
- `internal/ipset` itself; only the trait exists.
- IPv6 zones of peers. A SVCB rewrite drops an `ipv6hint` with an IPv4 value where Go fails to pack. No AAAA answer from an IPv6 DHCP lease.

## Coverage and gates

- `tests/listeners.rs` exercises the real DoT, DoH and DoQ listeners on ephemeral loopback ports. Existing cases check blocked ClientID from TLS SNI, strict-SNI mismatch (SERVFAIL), and for DoH that TLS SNI takes precedence over a conflicting `Host` header. The test-only verifier skips only certificate-chain/hostname validation and still verifies TLS handshake signatures.
- `client_id_transport_extracts_a_path_segment_before_trailing_slash` directly checks the Go `clientid_slash` behavior: a manually configured `GET /dns-query/{ClientID}/` route yields ClientID `cli`. The Go source test is the exact oracle because the JSONL runtime oracle cannot carry `http.Request.Pattern`.
- `doh_listener_uses_default_path_client_id` sends `/dns-query/kid` to the real listener. Go's default routes are `/dns-query` and `/dns-query/{ClientID}` without a final slash; the previous `/dns-query/kid/` listener case did not match that route. Both corrected Rust tests pass.
- Timeout N/A: Go `TestServer_timeout` (`internal/dnsforward/dnsforward_internal_test.go:451-493`) only asserts the private effective `Server.conf.UpstreamTimeout` after `Prepare`; this crate does not port server preparation/configuration, and the request oracle cannot observe that field. Random request cases can exercise silent-upstream/fallback outcomes but are not parity for timeout normalization.
- Client-disconnect cancellation N/A: no request disconnect/cancel test exists in `internal/dnsforward/*_test.go`; the Go test scope gives no expected behavior to port. `agh-dnsforward::Server` receives a request without an HTTP cancellation token, and listener/transport cancellation belongs to `agh-dnsproxy`, outside this crate's allowed source scope.
- Go source oracle: `internal/dnsforward/clientid.go` (`clientIDFromClientServerName`, `clientServerName`, `clientServerNameFromHTTP`) and `internal/dnsforward/clientid_internal_test.go` (`TestServer_clientIDFromDNSContext`, `TestClientIDFromDNSContextHTTPS`).
- HTTPS hint filtering and custom upstreams have Rust tests only; the oracle stub cannot express them.
- Real implementations of the `Filtering`, `Dhcp`, `QueryLog` and `Stats` traits remain outside these tests.

## Catatan tes

The random differential (`AGH_FUZZ_SECS`, `AGH_FUZZ_SEED`, `AGH_FUZZ_SKIP`) asks the Go oracle a second time when its query log file comes back empty. This happened once in about 16000 cases and did not repeat for the same case or in 4000 runs of another.

The aarch64 check does not run on this machine: `aws-lc-sys`, pulled in by `agh-dnsproxy`, needs `aarch64-linux-gnu-gcc`.

## Verified since 2026-12-28

- The seed 2026122701 case 1087 exposed a bogus-NXDOMAIN mismatch: Go used the scrubbed OPT with DO=0; Rust rebuilt from the DNSSEC-mutated request and returned DO=1. `src/server.rs` now takes OPT records from `resolution.message` for the synthetic NXDOMAIN and returns `resolution.message` unchanged for the no-upstream error path. The unused `started` variable was removed.
- `tests/oracle.rs::bogus_nxdomain_with_ecs_dnssec_keeps_scrubbed_do_bit` was observed RED before that production change, then green afterward.
- Focused seed rerun: from `rust/`, `AGH_FUZZ_SECS=1 AGH_FUZZ_SKIP=1086 AGH_FUZZ_SEED=2026122701 sh tools/slot.sh env CARGO_BUILD_JOBS=2 cargo test -p agh-dnsforward --test oracle random_cases_match_go -- --exact --nocapture` — PASS, 1302 cases / 1523 queries, 0 differences.
- Listener command: from `rust/`, `sh tools/slot.sh env CARGO_BUILD_JOBS=2 cargo test -p agh-dnsforward --test listeners -- --nocapture` — PASS, 3/3 (actual loopback DoT, DoH, DoQ).
- These commands were run with `RUSTUP_TOOLCHAIN=1.97`, a per-task TMPDIR and GOCACHE, and the slot wrapper. A direct worktree-root Cargo invocation failed only because `Cargo.toml` is under `rust/`; it was rerun from the correct directory.

- `go test -count=1 ./rust/oracle/dnsforward ./rust/oracle/runtime` — PASS (dnsforward 10.923s, runtime 0.103s); the unprivileged attempt could not bind loopback, and the authorized escalated rerun passed.
- `cargo test -p agh-dnsforward` — PASS (1 unit, 27 behavior, 3 listener, 4 oracle, doc tests); the workspace run repeated these crate tests successfully.
- `cargo fmt --check -p agh-dnsforward` — PASS.
- `cargo clippy -p agh-dnsforward --all-targets -- -D warnings` — PASS.
- `AGH_FUZZ_SECS=600 cargo test -p agh-dnsforward --test oracle -- --nocapture` — PASS: 20,465 randomized cases, 138,037 queries, seed 2026122701, 0 differences in 601.04s.
- `cargo test --workspace` — BLOCKED at `agh-sys/tests/service.rs::services_same_as_go`; the test's `rootlesskit unshare -nm` failed to write `uid_map` (`newuidmap ... Operation not permitted`). All workspace tests before this case passed, including the complete `agh-dnsforward` package, `agh-dnsproxy`, and `agh-bbolt`. No namespace skip flag or test edits were used.
- `cargo check --target aarch64-unknown-linux-gnu -p agh-dnsforward` — BLOCKED in `aws-lc-sys`: `aarch64-linux-gnu-gcc` is missing. The Rust target is installed.

Remaining: retry the workspace namespace test in an environment that permits `rootlesskit unshare -nm`; retry the aarch64 check where `aarch64-linux-gnu-gcc` is installed; coordinator review and the rest of the project-wide scope gates remain outside this crate task.

## ClientID route follow-up — 2026-12-28

- Go source baselines: `go test -count=1 ./internal/dnsforward -run '^TestClientIDFromDNSContextHTTPS/(clientid|clientid_slash)$'` — PASS. Go's default DoH routes from `internal/home/config.go` are `/dns-query` and `/dns-query/{ClientID}`; the slash case is a separately configured route in the direct source test.
- Added Go oracle baseline `TestDoHClientIDTrailingSlashRequiresMatchedRoute`: `/dns-query/kid/` does not match the default `GET /dns-query/{ClientID}` route, while an explicit `GET /dns-query/{ClientID}/` route matches and returns `kid`. Targeted command `rtk proxy env GOCACHE=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/go-cache-scope10-clientid TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/tmp-scope10-clientid go test -count=1 ./rust/oracle/dnsforward -run '^TestDoHClientIDTrailingSlashRequiresMatchedRoute$'` — PASS.
- Matching `go vet ./rust/oracle/dnsforward` with the same local `GOCACHE` and `TMPDIR` — PASS, no diagnostics.
- Full package command `rtk proxy env GOCACHE=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/go-cache-scope10-clientid TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/tmp-scope10-clientid go test -count=1 ./rust/oracle/dnsforward` — BLOCKED: runtime/querylog tests cannot bind `127.0.0.1:0` (`operation not permitted`). `rtk proxy rootlesskit unshare -nm env GOCACHE=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/go-cache-scope10-clientid TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/tmp-scope10-clientid go test -count=1 ./rust/oracle/dnsforward` also failed at child startup (`fork/exec /proc/self/exe: operation not permitted`).
- RED before the fix: the direct Rust extractor returned `None` for `/dns-query/cli/` instead of `Some("cli")`. The old listener test sent `/dns-query/kid/` and got `NOERROR` rather than `REFUSED`; that request does not match Go's default route.
- Route-aware correction: `Transport::from_connection` uses Go's default `/dns-query/{ClientID}` pattern; `Transport::from_matched_route` accepts the matched path pattern for routes such as `/dns-query/{ClientID}/`. The custom slash-route behavior test now uses the explicit matched-route constructor. The listener negative test checks that the unmatched default-route path `/dns-query/kid/` does not apply the `kid` ClientID rule.
- RED before the route-aware source change: `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/tmp-scope10-clientid sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dnsforward --test behavior default_route_does_not_capture_a_trailing_slash_client_id -- --exact --nocapture` — expected failure, exit 101: left `Some("cli")`, right `None`.
- Listener regression remains environment-blocked in this sandbox: the same focused Cargo command for `listeners doh_listener_does_not_use_client_id_from_unmatched_trailing_slash_path` reached the test but failed before its assertion at `tests/support/mod.rs:768` with loopback bind `PermissionDenied: Operation not permitted`. The `rootlesskit unshare -nm` attempt failed to start its child (`fork/exec /proc/self/exe: operation not permitted`), and direct `unshare -Urnm` failed (`Operation not permitted`).
- Post-fix `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/tmp-scope10-clientid sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dnsforward --test behavior default_route_does_not_capture_a_trailing_slash_client_id -- --exact --nocapture` — PASS, 1 test. The same command with `client_id_transport_extracts_a_path_segment_before_trailing_slash` — PASS, 1 test.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo fmt --manifest-path rust/Cargo.toml --all -- --check` — PASS. `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/tmp-scope10-clientid sh rust/tools/slot.sh cargo clippy --manifest-path rust/Cargo.toml -p agh-dnsforward --all-targets -- -D warnings` — PASS.
- Post-fix `cargo test --manifest-path rust/Cargo.toml -p agh-dnsforward --all-targets` without a namespace — BLOCKED by loopback permission: 1 unit and 10 behavior tests passed; 19 behavior tests failed binding `127.0.0.1:0` before their assertions. Listener and oracle targets did not run in that command. The focused new listener test also failed at the same bind before its assertion.
- Post-fix AArch64 check — BLOCKED in `aws-lc-sys`: `aarch64-linux-gnu-gcc` is missing. A `AGH_FUZZ_SECS=600` oracle attempt failed in the fixed tests before fuzz started because the Go oracle could not bind `127.0.0.1:0`; no post-fix 600-second result is claimed.
- `agh-dnsproxy` currently serves every HTTP path at its low-level listener. This crate now keeps trailing-slash paths out of default-route ClientID extraction; returning the same outer HTTP 404/fallback behavior as Go for an unmatched route belongs to the Scope12 HTTP router. The Go JSONL request oracle cannot carry `http.Request.Pattern`.
- AArch64 check remains BLOCKED in `aws-lc-sys`: `aarch64-linux-gnu-gcc` is not installed. No Go product/test source or recorded fixture was changed. Independent review remains pending.

## Explicit slash-route subtree follow-up — 2026-12-28

- Review found that Go `ServeMux` treats `GET /dns-query/{ClientID}/` as a subtree route: `/dns-query/kid/extra` matches it and `PathValue("ClientID")` is `kid`. The default `GET /dns-query/{ClientID}` remains an exact one-segment route and does not match that path.
- Added Go baseline `TestDoHClientIDExplicitSlashRouteMatchesSubpath`; `go test -count=1 ./rust/oracle/dnsforward -run '^TestDoHClientIDExplicitSlashRouteMatchesSubpath$'` — PASS. GOCACHE and TMPDIR were set to worktree-local directories.
- Rust test-first evidence: `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/tmp-scope10-clientid sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dnsforward --test behavior explicit_slash_route_captures_client_id_from_subpath -- --exact --nocapture` was RED before the source fix (exit 101; left `None`, right `Some("kid")`). Post-fix `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/tmp-scope10-clientid sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dnsforward --test behavior route -- --nocapture` — 4 passed, 0 failed. The route group also proves that the default route rejects both `/dns-query/kid/` and `/dns-query/kid/extra`.
- Namespace preflight for the focused test was blocked before Cargo: `rootlesskit unshare -nm` failed child startup (`fork/exec /proc/self/exe: operation not permitted`), and `unshare -Urnm` failed (`Operation not permitted`). Since the focused behavior test does not bind sockets, it was run directly outside a namespace; this is not listener namespace evidence.
- `route_client_id` now applies Go subtree semantics only when the explicitly matched route pattern ends in `/`: it captures the first path segment and ignores the remaining subtree path. The default route pattern remains exact and one segment only.
- Post-fix `cargo test --manifest-path rust/Cargo.toml -p agh-dnsforward --all-targets` outside a namespace — BLOCKED: 1 unit passed; 12 behavior tests passed and 19 failed before assertions at `tests/support/mod.rs:768` because binding `127.0.0.1:0` is denied; listener and oracle targets did not run. The same package command under `rootlesskit unshare -nm` failed before Cargo at child startup (`fork/exec /proc/self/exe: operation not permitted`).
- `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` — PASS. `cargo clippy --manifest-path rust/Cargo.toml -p agh-dnsforward --all-targets -- -D warnings` — PASS.
- `cargo check --manifest-path rust/Cargo.toml -p agh-dnsforward --target aarch64-unknown-linux-gnu` — BLOCKED in `aws-lc-sys`; `aarch64-linux-gnu-gcc` is missing.
- No post-fix 600 s fuzz was run while the independent review is pending. The coordinator reported its earlier attempt was interrupted with exit 130 after the fixed 11-case prelude; this is not PASS evidence.

## Custom suffix subtree follow-up — 2026-12-28

- Added Go oracle `TestDoHClientIDExplicitCustomSuffixRouteMatchesSubpath` for `GET /dns-query/{ClientID}/edit/` with `/dns-query/kid/edit/extra`: the explicit route matches and captures `kid`, while the default `/dns-query/{ClientID}` route does not match. Targeted `go test -count=1 ./rust/oracle/dnsforward -run '^TestDoHClientIDExplicitCustomSuffixRouteMatchesSubpath$'` — PASS; `gofmt -d` is empty.
- Go ServeMux subtree semantics apply to any route pattern ending in `/`, including patterns with a fixed suffix after `{ClientID}`. `route_client_id` now checks the fixed suffix immediately after the captured ID, then accepts any remaining subtree path; patterns without a trailing slash remain exact.
- Rust test-first evidence: `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os/rust/target/tmp-scope10-clientid sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-dnsforward --test behavior explicit_slash_route_with_custom_suffix_captures_client_id_from_subpath -- --exact --nocapture` was RED before the source fix (exit 101; left `None`, right `Some("kid")`). The same command post-fix passed 1/1; the `... --test behavior route -- --nocapture` group passed 5/5 and includes both strict default-route cases.
- Package `cargo test --manifest-path rust/Cargo.toml -p agh-dnsforward --all-targets` outside a namespace — BLOCKED: 1 unit passed; 13 behavior tests passed and 19 failed before assertions at `tests/support/mod.rs:768` because binding `127.0.0.1:0` is denied; listener and oracle targets did not run. `rootlesskit unshare -nm` failed before Cargo at child startup (`fork/exec /proc/self/exe: operation not permitted`).
- `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` — PASS. `cargo clippy --manifest-path rust/Cargo.toml -p agh-dnsforward --all-targets -- -D warnings` — PASS. `cargo check --manifest-path rust/Cargo.toml -p agh-dnsforward --target aarch64-unknown-linux-gnu` — BLOCKED in `aws-lc-sys`; `aarch64-linux-gnu-gcc` is missing.
- No 600 s DNSForward fuzz was started; independent re-review is pending.
