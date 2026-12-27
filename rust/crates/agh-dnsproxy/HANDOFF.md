# agh-dnsproxy handoff

## Current takeover state — 2026-12-27

Branch `s3-dnsproxy`, worktree `.worktrees/s3-dnsproxy`, current DoT bootstrap
parity commits `2dd339f9`, `bb6eaae1`, and `62b72099`. The preceding transport
tests also cover ten serial DoT exchanges, concurrent DoT requests released by
a barrier, pooled DoT reconnect/deadline behavior, and truncated DoQ listener
input. The current bootstrap adapter is DoT-only, keeps one persistent
`DotUpstream` pool, resolves before each pool check, and uses the current
exchange's resolved addresses only for new/retried dials.

Coordinator verification on the current source: four focused DoT unit tests
and the owned DoT Go-oracle test passed; the full crate has 9/10 unit tests
passing, with QUIC 0-RTT blocked by socket permission before integration tests
run. Formatting and clippy pass. AArch64 is blocked by missing
`aarch64-linux-gnu-gcc`. The `plain_proxy_go` 600-second attempt exits after
0.60 seconds on denied loopback bind, so no fuzz scripts run. No generic
DoH/DoQ bootstrap parity or Scope 5 completion is claimed.

Scope 5 source already contains DoT, DoH over H1/H2/H3, DoQ, and DNSCrypt
upstreams; DNS stamps; ALPN handling; 0-RTT; QUIC connection reuse; DoT/DoH
idle connection reuse; bootstrap resolver hooks; and Go-compatible address and
stamp parsing. This is implementation inventory, not a current test PASS.

The live QUIC source uses `LazyEndpoint`: constructors prepare TLS/config only,
and `Endpoint::client` is called from `LazyEndpoint::get` during first exchange.
`tests/oracle.rs::quic_upstream_construction_matches_go_without_socket_access`
already compares H3 and DoQ constructor addresses with the Go oracle. The old
handoff claim that the constructor still binds eagerly was stale. Run the test
through the Cargo slot before treating this as verified behavior.

Open work for this scope:

- Investigate `plain_proxy_go`: handoff records one intermittent mismatch at
  the exact differential assertion, followed by three passes. It did not save
  the failed seed or full output. The test compares complete Go/Rust JSON for
  each fixed and seeded script. No cause is established yet. Two timing leads
  need checking against a captured diff: Go's oracle client deadline is 250 ms
  while the Rust helper had 350 ms (now aligned to 250 ms in the unverified
  working diff), and Go `proxy/cache.go` has a TODO noting direct `time.Now`
  can make cache tests flaky; a cached-answer TTL can differ across a Unix
  second boundary because Rust and Go scripts run sequentially.
- The coordinator reran the focused DoT unit and owned-bootstrap oracle tests;
  both pass on the current source. The 600-second `plain_proxy_go` attempt is
  BLOCKED before any fuzz scripts run: the Go listener cannot bind loopback
  (`Operation not permitted`) after 0.60 seconds. Retry the full differential
  campaign only when local loopback sockets are available.
- Complete the rows and gaps in [GO-TEST-MAP.md](GO-TEST-MAP.md). The new DoT
  pool reconnect/deadline unit tests now pass. The truncated DoQ oracle test
  was not reached because the full crate test stops at a QUIC 0-RTT socket
  permission failure. The map still records no real expired-socket DoT
  deadline check and no local-only encrypted bootstrap fallback. DoH/DoQ
  bootstrap lifecycle parity remains Partial.
- The borrowed `&dyn BootstrapResolver` constructor remains eager for
  compatibility. The owned `Arc<dyn BootstrapResolver>` path is explicitly
  `dot_upstream_with_owned_bootstrap`; it accepts hostname DoT only. Every DoT
  exchange resolves under the configured deadline before checking the pool,
  matching Go's `Exchange` ordering. The persistent `DotUpstream` keeps pooled
  sockets when resolver answers change; if a pooled exchange fails, reconnect
  dials with the target list resolved for that exchange. A timed out lookup
  fails before the pool is consulted, as in Go. Fake-dialer tests cover changed
  answers, pool reuse, resolver and candidate error text, deadline-separated
  TLS dialing, and reconnect target selection. Test-first RED was
  `cargo test -p agh-dnsproxy --lib dot`: 3 of 4 tests failed on the previous
  implementation and the existing pool lifecycle test passed. The RED showed a
  bare resolver error, `no bootstrap addresses` instead of `no addresses`, and
  a dial delayed 2x the Exchange deadline being canceled; the multi-candidate
  assertion was not reached until the empty-result assertion was fixed. The
  current focused run `cargo test -p agh-dnsproxy --lib dot_` passes all 4 DoT
  unit tests in 0.13 s, and the Go bootstrap timeout oracle passes 1/1 in 10.39 s. The first
  oracle attempt failed to compile because two boxed error types were inferred
  inconsistently; explicit trait-object coercions fixed that test-only issue.
  `cargo test -p agh-dnsproxy` runs 10 unit tests: 9 pass and
  `upstream_quic::tests::quic_upstreams_accept_resumed_0rtt` fails with OS
  `Operation not permitted` while opening its QUIC socket; integration tests
  are not reached. Do not claim full transport validation.
- DoH and DoQ owned-bootstrap lifecycle parity remains Partial. DoH needs lookup
  tied to HTTP-client/transport creation or reset, and DoQ to QUIC connection
  creation/reconnect. Do not route either transport through the DoT-only API or
  claim generic owned-resolver parity.
- `cargo fmt --all -- --check` and
  `cargo clippy -p agh-dnsproxy --all-targets -- -D warnings` pass. The AArch64
  check is blocked because `aarch64-linux-gnu-gcc` is not installed. The
  600-second `plain_proxy_go` campaign was attempted but failed in 0.60 s at
  `tests/oracle.rs:261` when loopback bind returned `Operation not permitted`;
  zero fuzz scripts ran. `rootlesskit` is not available in PATH.
- The Go `bootstrap_timeout` oracle case uses a delayed in-process
  `upstream.Resolver` stub; `TestBootstrapTimeout` passed in 0.106 seconds when
  rerun by the coordinator. Coordinator reran the Rust
  `owned_dot_bootstrap_defers_to_exchange_and_matches_go` oracle test: 1/1
  passed. It checks constructor return before lookup and each delayed lookup
  stopping within the configured exchange deadline. Loopback UDP binding and
  `rootlesskit unshare -nm` were both denied by the sandbox, so this test uses
  no sockets.
- Exact-name Go test audit now includes `upstream`, encrypted `proxy` listener,
  and `internal/bootstrap` `Test`/`Fuzz` declarations. There are no Go `Fuzz*`
  targets in those transport packages; the required 600-second campaign is
  the Rust/Go differential oracle. The map records remaining listener, cert,
  resolver ordering, and candidate-dial gaps.
- Go-only coverage audit was refreshed from actual Go source and Rust test
  source at clean worktree HEAD `9c267ad6`. No oracle case was added and no Go
  test/Cargo command was run in this static audit. The exact gaps are in
  `GO-TEST-MAP.md`: Go's H3 proxy test uses GET/0-RTT while the Rust listener
  test covers POST; the Rust H2/H3 race tests use separate single-protocol
  listeners instead of Go's dual-protocol delayed-handshake winner cases; and
  there is no direct Rust H1/H2 TLS-session `DidResume` assertion. DoQ tests
  cover client reconnect, server restart, reuse, and accepted 0-RTT, but not
  Go's server-side active-connection close followed by ten concurrent queries.
- DoH3 GET boundary work: Go `proxy/serverhttps_test.go` builds the RFC 8484
  query with `base64.RawURLEncoding` and selects `http3.MethodGet0RTT` for its
  H3 client; quic-go `http3/client.go` rewrites `GET_0RTT` to wire method
  `GET`; `proxy/serverhttps.go` accepts GET and decodes the `dns` parameter.
  Rust `https3::answer` routes GET through the shared `decode_doh_packet`, and
  `server.rs` sets TLS `max_early_data_size = u32::MAX`. Added a Go
  `Proxy.ServeHTTP` handler-boundary oracle and a Rust unit test for the same
  raw URL-safe DNS packet. Go baseline passed:
  `rtk env GOCACHE=/tmp/agh-doh3-get-oracle-20261227/gocache TMPDIR=/tmp/agh-doh3-get-oracle-20261227 go test ./rust/oracle/dnsproxy -count=1 -run '^TestDoH3ServerVisibleGETHandlerBoundary$' -v`
  (1/1, 0.006 s). This does not exercise QUIC. The Rust focused unit command
  is pending because the coordinator's bbolt fuzz owns the Cargo slot:
  `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-dnsproxy --lib https::tests::doh_get_decoder_accepts_go_raw_url_query_at_h3_handler_boundary -- --exact`.
  Actual H3 GET listener dispatch, accepted 0-RTT, and a full Go-equivalent
  transport exchange remain unverified; keep the map row Partial. Coordinator
  rerun of the Rust decoder boundary test passed on current HEAD:
  `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 cargo test --offline --manifest-path rust/Cargo.toml -p agh-dnsproxy --lib https::tests::doh_get_decoder_accepts_go_raw_url_query_at_h3_handler_boundary -- --exact`
  (1 passed, 0 failed).
- DoQ server-close concurrency: Go
  `upstream/doq_internal_test.go::TestDNSOverQUIC_Exchange_quicCloseConn`
  first warms a DoQ connection, calls `srv.closeConns()` while leaving the
  listener alive, then starts ten goroutines calling `Exchange` and asserts
  every result has no error. Rust previously had no fake connection seam, so
  the private `DoqRequestOps` seam now drives the production retry loop and a
  kernel-free fake test; the fake marks the cached generation closed, barriers
  ten stale exchanges, and checks that all ten succeed after exactly one new
  generation is created. This does not exercise Quinn, TLS, or UDP and cannot
  prove actual transport recovery. Coordinator rerun on current HEAD passed:
  `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 cargo test --offline --manifest-path rust/Cargo.toml -p agh-dnsproxy --lib upstream_quic::tests::doq_server_close_recovers_ten_concurrent_exchanges_without_sockets -- --exact`
  (1 passed, 0 failed). Keep
  `upstream.TestDNSOverQUIC_Exchange_quicCloseConn` Partial until a real local
  QUIC server-close test is run where socket permissions allow it.
- Go resolver cache/staleness/expiry and hosts-file tests have no counterpart
  in this crate. `internal/bootstrap.TestResolveDialContext` also lacks a Rust
  resolver-backed dial handler, preferred-family sorting, invalid-address
  filtering, actual TCP dial fallback, and the no-address result. Do not count
  `FallbackUpstream` as equivalent: it retries DNS exchanges after bootstrap
  has already produced candidates.
- Go `proxy.TestProxy_HandleDNSRequest_dnscrypt` exercises DNSCrypt UDP and
  TCP with cache and ECS enabled. This crate has no DNSCrypt listener. The
  `agh-dnscrypt` handler's `Result<Msg, Error>` cannot drop a valid blocked
  request; its owner must expose `Result<Option<Msg>, Error>` or an agreed
  adapter before proxy integration can match Go. No cross-crate source edit
  was made.
- DNSCrypt listener no-reply parity depends on the owning
  `agh-dnscrypt::Resolver::start` API. It currently accepts a handler returning
  `Result<Msg, Error>`; Go can drop a blocked request. The requested shape is
  `Result<Option<Msg>, Error>`. Report this cross-crate dependency to the
  coordinator; do not edit `agh-dnscrypt` here.
- Rerun current crate tests, fmt, workspace clippy, relevant workspace tests,
  and aarch64 check. Prior workspace run stopped at the unrelated
  `agh-sys::services_same_as_go` namespace setup (`Operation not permitted`);
  prior aarch64 run reported missing `aarch64-linux-gnu-gcc`. Recheck both.
- No independent reviewer has reviewed this current HEAD after the recent
  DoT/DoH reuse changes. Do not merge this branch; request review from the
  coordinator.

## Required commands / resource rules

Use `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2`; all Cargo commands must run as
`sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo ...`.
Do not set `CARGO_TARGET_DIR`. Use a unique `TMPDIR` inside this worktree's
`rust/target` and remove temporary files afterwards. Do not run Cargo while
another heavy build/fuzz owns the slot. Use only local loopback stubs and high
ports; no public DNS queries, sudo, or host network changes.

Suggested order once the slot is free:

1. `AGH_FUZZ_SECS=150` targeted `plain_proxy_go` reruns with `--nocapture`; if
   it fails, preserve the exact failing seed, script, and Rust/Go JSON.
2. Run the borrowed eager compatibility test, the owned DoT bootstrap oracle,
   and fake dial-lifecycle unit tests, then run the package. The last run used
   a unique temporary directory and Go cache under `/tmp`; the first oracle
   attempt had a compile-only error-type inference failure, then passed after
   explicit boxed-trait coercions. The current package run remains blocked by
   the QUIC socket permission error above:

   ```bash
   RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-dnsproxy --test oracle borrowed_bootstrap_constructor_remains_eager -- --exact
   RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-dnsproxy --test oracle owned_dot_bootstrap_defers_to_exchange_and_matches_go -- --exact
   RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-dnsproxy --lib dot_
   RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-dnsproxy
   ```
3. Run `AGH_FUZZ_SECS=600` on the full oracle suite after the final source
   change; save the exact seed, script count, difference count, and elapsed
   time. Exact command:

   ```bash
   AGH_FUZZ_SECS=600 RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-dnsproxy --test oracle plain_proxy_go -- --exact
   ```
4. Run fmt check, workspace clippy with `-D warnings`, and the aarch64 check:

   ```bash
   RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo fmt --all -- --check
   RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo clippy --workspace --all-targets -- -D warnings
   RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo check --target aarch64-unknown-linux-gnu -p agh-dnsproxy
   ```
5. Update this file with actual command output and limits, make a small local
   WIP commit, then ask the coordinator for independent review.

## Scope 3 interfaces available to dependents

- `Config::messages`: injectable `MessageConstructor` for NXDOMAIN, SERVFAIL,
  NOTIMP, and FORMERR.
- `Request::connection`: `ConnectionInfo` carries SNI, Host, and encoded path.
- `Resolution::statistics`: per-request `QueryStatistics` with main/fallback
  upstream results, including cache hits and errors.
- `Config::trusted_proxies`, `Config::http_server_header`, and
  `Proxy::doh_client_address`.
- `BootstrapResolver`, `upstream_from_address_with_bootstrap`, and
  `upstream_from_stamp_with_bootstrap` use caller-provided IP results for
  provider names without changing the TLS authority.

`agh-dnsforward` must consume `Request::connection` and
`Resolution::statistics` in its own crate; do not edit it from this worktree.

## Earlier evidence (historical; rerun against current HEAD)

- Prior work reports a 600-second Go-oracle fuzz with 12,343 scripts and zero
  differences, but it predates the current unverified transport changes and
  does not close this takeover's fuzz requirement.
- Earlier test runs reported Go ALPN token parity, malformed stamp parity,
  DNSCrypt stamp round-trip, DoH race/fallback, 0-RTT, restart, and transport
  tests passing. The current `GO-TEST-MAP.md` identifies what is still absent
  or only partially equivalent. These reports are not current PASS evidence.
- Earlier `cargo fmt`, clippy, and some workspace checks were reported passing.
  Workspace namespace and AArch64 toolchain blockers must be reprobed on this
  source state.
- `plain_proxy_go` had one unspecified intermittent differential failure and
  three later passes. Do not infer the failing input from the handoff.

## Cross-crate dependency

DNSCrypt no-reply support must be added by the `agh-dnscrypt` owner or through
an agreed small trait/API. Keep this branch limited to
`rust/crates/agh-dnsproxy`, `rust/oracle/dnsproxy`, this HANDOFF, and
`GO-TEST-MAP.md` unless the coordinator grants a documented scope change.
