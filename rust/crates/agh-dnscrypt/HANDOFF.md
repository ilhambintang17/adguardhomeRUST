# agh-dnscrypt

Scope 5 DNSCrypt is implemented in worktree `s5-dnscrypt`, pending independent
review and merge. The crate includes certificate/config, client, packet crypto,
padding/TCP framing, UDP/TCP resolver, and DNS stamp handling. The Go JSONL
oracle includes a loopback-only bind option for IPv6 UDP source-address tests.

## Evidence

- `go test ./rust/oracle/dnscrypt`: PASS (no package test files), run before the
  Rust implementation.
- Baseline `cargo test -p agh-dnscrypt --test oracle -- --nocapture`: expected
  E0583 for the absent `certificate`, `client`, `framing`, `packet`, and
  `server` modules.
- `cargo fmt --all -- --check`: PASS.
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS.
- `cargo test -p agh-dnscrypt --all-targets -- --nocapture`: PASS, 17 unit
  tests and 2 oracle tests. Interop covers Go client -> Rust server and Rust
  client -> Go server across UDP/TCP and XSalsa20Poly1305/XChaCha20Poly1305,
  with normal, large, EDNS, and handler-error responses. The default 2-second
  parser run reported 98,348 generated cases, zero differences.
- Differential fuzz:
  `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=1879181995 cargo test -p agh-dnscrypt --test oracle parsers_same_as_go -- --exact --nocapture`
  PASS, 600.40 s, 29,148,428 generated stamp/certificate cases, zero
  differences.
- `cargo check --workspace --target aarch64-unknown-linux-gnu`: PASS, 30.97 s.
- After W1's review findings, `cargo test -p agh-dnscrypt --all-targets --
  --nocapture`: PASS, 22 unit tests and 2 oracle tests; 100,472 generated
  parser cases, zero differences. Fixed both findings: TCP reads now enforce
  Go's 2-second first-frame and 8-second idle deadlines; client timeout now
  covers resolution, candidate dials, and certificate exchange. Candidate
  fallback stops after a connection succeeds. Localhost regressions cover a
  stalled first frame, idle timeout after a frame, fallback after a refused
  candidate, no retry after a connected candidate fails, and timeout during a
  stalled certificate exchange.
- Post-review `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `cargo check --workspace --target aarch64-unknown-linux-gnu`: PASS.
- Final differential fuzz after all changes:
  `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=1879181995 cargo test -p agh-dnscrypt --test oracle parsers_same_as_go -- --exact --nocapture`
  PASS, 600.42 s, 28,943,698 generated cases, zero differences and no crashes.
- Direct `cargo test --workspace` without skips failed only at
  `agh-sys/tests/service.rs::services_same_as_go`. Host error:
  `[rootlesskit:parent] error: failed to setup UID/GID map: newuidmap 289063 [0 1000 1 1 100000 65536] failed: newuidmap: write to uid_map failed: Operation not permitted`; panic at `crates/agh-sys/tests/service.rs:606`. No skip was set.
- The identical workspace suite passed using a temporary PATH adapter for
  `rootlesskit unshare -nm` that ran `/usr/bin/unshare -Urnm --`: 197 passed,
  0 failed, 0 ignored, including `services_same_as_go`. The temporary adapter
  and TMPDIR were removed.

## Go test audit notes

- Full upstream test-by-test map is in
  [`rust/oracle/dnscrypt/GO-TEST-MAP.md`](../../oracle/dnscrypt/GO-TEST-MAP.md):
  current counts are 24 of 27 top-level tests mapped, 2 partial, and 1 not
  applicable. The remaining partials are the exact external OpenDNS fixture
  (synthetic field offsets are now covered) and Go's unknown construction value,
  which has no safe Rust enum equivalent.
- Upstream module `github.com/AdguardTeam/dnscrypt@v0.0.3` verification:
  `go test ./...` PASS (56 tests, 7 packages); `go vet ./...` PASS (exit 0,
  no output). No Cargo or fuzz command was run during this audit.

- Ported coverage includes certificate marshal/decode/signature/date, config
  generation and stamps, key hex helpers, construction text, TXT escaping,
  certificate priority/invalid candidates, packet encryption/decryption,
  padding, nonce/magic rejection, UDP/TCP serving, TCP connection reuse, UDP
  truncation, and EDNS sizing.
- The upstream `dnscrypt-cert.opendns.txt` fixture is not copied or edited. The
  parser differential uses generated certificates. A synthetic fixed-field
  wire test now covers the Go fixture's serial, construction, and date offsets
  without reproducing its signature or copying its bytes; its Go oracle test
  passes, and its Rust package run is pending the Cargo lane. The upstream
  private closed-listener test has no direct Rust method because the Rust server
  owns cancellation and its socket; UDP/TCP shutdown and serving paths are
  tested instead.
- The upstream Go default handler forwards to an external resolver. Rust
  `Resolver::start` requires an injected handler, matching the AGH integration
  boundary and keeping all tests local.

## Crypto compatibility and lock state

Go derives the shared key by X25519 followed by HSalsa20 or HChaCha20 with a
zero 16-byte input before applying NaCl secretbox. The pinned
`crypto_secretbox = 0.1.1` remains the AEAD; direct `chacha20 = 0.9.1` and
`salsa20 = 0.10.2` dependencies expose the exact precomputation primitives.
Both versions were already present transitively in `rust/Cargo.lock`. Context7
returned current chacha20 docs but could not establish that they match 0.9.1;
salsa20 had no exact Context7 match, so its locally installed locked 0.10.2
source was checked.

Cargo updated the DNSCrypt dependency entry in this branch's `rust/Cargo.lock`
to list those two already locked packages. The diff is intentionally left for
the coordinator to merge. Review follow-up temporary files were removed after
verification.

## Review/merge status

No push or merge has happened. TCP read deadlines, overall client timeout, and
Go-parity candidate fallback are implemented and tested. All crate gates,
workspace tests (with the documented host adapter), final 600-second fuzz, and
W1's independent re-review passed. Benchmarking was not run; it is held for the
coordinator's solo M1/final benchmark slots.

## Review fixes (2026-12-28)

API change for `agh-dnsproxy`:

- The `Resolver::start` handler now returns `Result<Option<Msg>, Error>`.
  `Ok(None)` sends nothing and keeps a TCP connection open (Go: the handler
  writes no message, `Res == nil` in the proxy). `Err` still answers SERVFAIL.
- `Client::connect` takes `udp_size` as Go's `ClientConfig.UDPSize`: 0 means
  512, other values are no longer raised to 512. Go's DNSCrypt upstream leaves
  it unset, so the proxy has to pass 0 or 512 to behave the same. The
  `resp.Id != req.Id` check lives in Go's upstream, not in this crate.

Fixed, each with a test that failed before:

- Wildcard UDP sockets reply from the queried address (`src/udp.rs`, `nix`
  packet info, already locked; `Cargo.lock` gained the one dependency line).
- `shutdown` waits for running handlers. TCP replies are still sent; the UDP
  socket closes at once, so UDP replies are lost, as in Go. `shutdown` has no
  deadline of its own; wrap it in a timeout.
- Client: `dnscrypt query is too large`, random certificate query ID with the
  `miekg/dns` check (UDP skips other IDs, TCP fails), recursion desired.
- TCP frames are written in one write.
- The provider name is no longer lowercased for the handshake, as in Go.

`tests/oracle/hostile.rs` sends the same hostile packets to a Go and a Rust
server with one certificate, and runs both clients against one hostile resolver.

Not done or not tested: Go binds `0.0.0.0` with network `udp`/`tcp` as a
dual-stack socket, Rust binds the address as given; link-local IPv6 replies;
UDP hostile cases are 40 fixed probes per construction per run. The 600-second
hostile run above only times TCP packets and client exchanges; it does not prove
600 seconds of UDP differential fuzzing. Next: include randomized UDP probes in
the timed loop and report UDP counts separately, then rerun the 600-second test.

## Stopped 2026-12-28 (usage limit)

Done: review findings 3, 4 and 7 fixed, committed, each with a test that failed
first. `cargo test -p agh-dnscrypt --all-targets` (31 unit, 3 oracle), fmt and
workspace clippy pass; aarch64 `cargo check` passes.

Not done: no clean 600 s run of `hostile_packets_same_as_go`. Two runs stopped on
harness faults (random query ID in a pointer; a byte overwrite that left random
ciphertext intact), both fixed. The third run was killed before a result. One
full test run also had a single oracle failure that six reruns did not
reproduce; its message was not captured. Independent review is still needed.

Next:

    AGH_FUZZ_SECS=600 sh <repo>/rust/tools/slot.sh env CARGO_BUILD_JOBS=2 \
      cargo test -p agh-dnscrypt --test oracle hostile_packets_same_as_go -- --nocapture

## Resumed hostile differential (2026-12-28)

Coordinator reran the exact hostile Go/Rust differential test above with
`AGH_FUZZ_SEED=1879181995` and `AGH_FUZZ_SECS=600` through `slot.sh`.
Result: PASS after 625.07 seconds; 219,984 server packets and 27,498 client
cases (6,571 accepted), zero differences. The prior stopped-run note is
historical; this closes that specific outstanding fuzz item. No other crate
gate or workspace result is implied by this test.

## Coverage follow-up in progress

- `GO-TEST-MAP.md` now marks the two existing candidate-fallback tests as mapped;
  their current package gate still needs an independent rerun.
- The REFUSED certificate fetch, full bad-nonce client exchange, complete
  generated-stamp fields, XSalsa display string, and XChaCha response tampering
  now have Go-backed Rust tests. Their latest evidence is listed below.
- The two audited error-context mismatches are now covered by red→green local
  Go-oracle tests: `refused_certificate_fetch_matches_go` verifies the
  `fetching cert: ` prefix, and
  `full_client_exchange_matches_go_on_bad_server_nonce` verifies the full
  `exchanging: decrypting response: decrypting server response: unexpected
  nonce` text. See the latest verification section below.
- The cached upstream OpenDNS TXT fixture is outside this workspace. Do not copy
  or edit it. The synthetic fixed-field test was added with a Go oracle baseline;
  the exact fixture remains a documented exception.
- The hostile timed loop now compares randomized UDP probes against Go and Rust
  concurrently and reports UDP probe/reply counts separately. Its 600-second
  rerun is pending release of the single-heavy-fuzz lane; the previous 625.07 s
  run still covers only the earlier TCP/client loop.

## Resume coverage verification (2026-12-28)

- Go baseline `TestCryptoConstruction_String`,
  `TestResolverConfig_CreateStamp`,
  `TestDNSCryptResponseEncryptDecryptXChacha20Poly1305`,
  `TestClient_ExchangeContext_validateNonce`, and `TestClient_FetchCert_fail`
  passed in the cached `github.com/AdguardTeam/dnscrypt@v0.0.3` module. The
  first two and XChaCha test were run on host-local Go tests; nonce and fetch
  tests ran inside an isolated loopback namespace.
- `generated_resolver_stamp_matches_go_fields` compares the complete encoded
  stamp from the deterministic Go fixture and the parsed fields. The XSalsa
  display string is now asserted next to XChaCha. `tampered_response_is_rejected_for_both_constructions`
  checks XChaCha and XSalsa authentication rejection.
- The REFUSED certificate test was first RED (`failed to fetch dnscrypt
  certificate` vs Go's `fetching cert: failed to fetch dnscrypt certificate`);
  `Client::connect` now applies Go's fetch context to fetch-stage errors while
  preserving pre-fetch validation errors. The full bad-nonce client test was
  first RED (`unexpected nonce` vs Go's full exchange context); `Client::exchange`
  now matches that error chain.
- Focused RED→GREEN tests:
  `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test -p agh-dnscrypt --test oracle hostile::full_client_exchange_matches_go_on_bad_server_nonce -- --exact --nocapture`
  → 1 passed, and the same form with
  `refused_certificate_fetch_matches_go` → 1 passed. Both ran in an isolated
  `unshare -Urnm` namespace with `lo` enabled; no host interfaces were changed.
- Full crate command inside the same isolated namespace:
  `cargo test --manifest-path rust/Cargo.toml -p agh-dnscrypt --all-targets -- --nocapture`
  → 32 unit + 6 oracle passed, 0 failed. Parser differential: 98,722 generated
  cases, 0 differences. The short hostile default run reported 96 TCP server
  packets, 12 UDP probes (2 replies, 6 per construction), and 12 client cases
  (4 accepted), 0 differences.
- Workspace `cargo fmt --all -- --check`: PASS. Workspace `cargo clippy
  --workspace --all-targets -- -D warnings`: PASS. `cargo check -p agh-dnscrypt
  --target aarch64-unknown-linux-gnu`: PASS.
- The final 600-second hostile differential with timed UDP and TCP remains
  pending the coordinator's single-heavy-fuzz lane. Do not claim UDP fuzz PASS
  until that command finishes. `agh-dnsproxy` must avoid adding a second
  `fetching cert:` or exchange-error prefix after these public client errors.

## Closeout prep (2026-12-28)

- `hostile_packets_same_as_go` already includes timed randomized UDP server
  probes for both constructions, alongside TCP server packets and DNSCrypt
  client cases. It prints separate UDP probe and reply totals, plus per-
  construction probe counts. The required 600-second post-change run is still
  pending the heavy-test lane.
- Added `synthetic_certificate_fixed_fields_match_go_wire_offsets` and the Go
  baseline `TestSyntheticCertificateFixedFieldsMatchGoWireOffsets`. The Go
  baseline checks the fixture's published serial, construction, and validity
  values using synthetic bytes, without copying its external certificate.
  `go test -count=1 ./rust/oracle/dnscrypt` and `go vet
  ./rust/oracle/dnscrypt` pass; `gofmt -d` is empty. The Rust test is added but
  has not run while Cargo is held.
- The latest cached upstream module `go test -count=1 ./...` rerun with
  `GOPROXY=off` was blocked by sandbox loopback permissions (`listen udp/tcp
  127.0.0.1:0: operation not permitted`); this did not establish a source
  mismatch. `rootlesskit unshare -nm` could not start its child
  (`fork/exec /proc/self/exe: operation not permitted`). Earlier successful
  Go module test evidence above is from the prior permitted environment.
- Remaining map exceptions are the original external OpenDNS certificate bytes
  (not copied) and Go's unknown construction value, which has no Rust enum
  counterpart. Package all-targets, fmt/clippy, AArch64, and final UDP/TCP
  600-second fuzz must be rerun after the final source/test changes.

## Coordinator recheck at `fc8ba86d`

- `go test -count=1 ./rust/oracle/dnscrypt` → PASS (0.017 s).
- `go vet ./rust/oracle/dnscrypt` → PASS (exit 0, no diagnostics).
- `gofmt -d rust/oracle/dnscrypt/main_test.go` → empty output.
- These commands were rerun by the coordinator with a worktree-local Go cache
  and temporary directory. The new Rust synthetic-wire test, Cargo gates,
  independent review of the new test, and post-change timed fuzz remain open.

## IPv6 wildcard UDP source regression follow-up

- The Go oracle accepts an IPv6 wildcard bind only for port 0 when
  `net.Interfaces()` reports exactly one interface: `lo`, up and loopback.
  Outside that loopback-only network it rejects the request before binding.
  Ordinary oracle binds remain loopback-only and use port 0 or a high port.
- `ipv6_udp_certificate_source_matches_go` now starts both Go and Rust servers
  on `[::]:0` and sends the same query to each server at `[::1]:<port>`. It
  checks the received source address, response ID/question, answer, and exact
  reply wire equality. The Go server is started first, so its loopback-only
  guard runs before the Rust wildcard server can be started.
- Added `TestSharedServerIPv6WildcardBindIsLoopbackOnly` to prove both safe
  rejection on the regular host and actual wildcard binding when the test runs
  in a namespace exposing only its up `lo`. The namespace run used
  `unshare -Urnm` with `ip link set lo up`; `ip -o link show` listed only `lo`
  (`LOOPBACK,UP,LOWER_UP`). No host interface was changed.
- The Rust IPv6 integration test requires the same isolated, only-`lo`
  namespace. Run the focused Rust test and the full package `--all-targets`
  command inside the exact wrapper below; running either outside it is expected
  to fail because the Go oracle rejects wildcard binds on a network with other
  interfaces. Do not skip or relax the source/wire assertions.
- Go evidence after this test change:
  `go test -count=1 -run '^(TestSyntheticCertificateFixedFieldsMatchGoWireOffsets|TestSharedServerIPv6WildcardBindIsLoopbackOnly)$' ./rust/oracle/dnscrypt`
  passed on the host (0.005 s; wildcard rejection path), and
  `go test -count=1 -run ^TestSharedServerIPv6WildcardBindIsLoopbackOnly$ ./rust/oracle/dnscrypt`
  passed in the isolated namespace (0.005 s; actual wildcard bind path).
  Both used worktree-local `GOCACHE` and `TMPDIR`. Default sandbox namespace
  creation was denied; the successful `unshare -Urnm` command ran through the
  authorized escalated `rtk proxy` path.
- Go test-first evidence: with `main.go` temporarily restored to the parent
  version, the isolated namespace test failed at the wildcard start with
  `oracle requires a loopback address and a high port`; restoring the guard
  made the same test pass. The temporary source restore was undone before
  commit.
- No production Rust code changed. The prior packet-info unit test covers the
  helper path, but the new end-to-end Rust wildcard regression is not proven
  until the Cargo integration test runs. Fmt/clippy/AArch64, package gates,
  post-change UDP/TCP 600-second fuzz, and independent review remain pending.
- Focused commands for the released Cargo lane (from this worktree):

  ```sh
  rtk proxy unshare -Urnm sh -c 'ip link set lo up && rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test -p agh-dnscrypt --test oracle ipv6_udp_certificate_source_matches_go -- --exact --nocapture'
  rtk proxy unshare -Urnm sh -c 'ip link set lo up && rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test -p agh-dnscrypt --all-targets -- --nocapture'
  rtk proxy unshare -Urnm sh -c 'ip link set lo up && rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=1879181995 sh rust/tools/slot.sh cargo test -p agh-dnscrypt --test oracle hostile_packets_same_as_go -- --nocapture'
  rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo fmt --all -- --check
  rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo clippy --workspace --all-targets -- -D warnings
  rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo check -p agh-dnscrypt --target aarch64-unknown-linux-gnu
  ```

  Package tests and the hostile UDP/TCP campaign are pending the Cargo lane;
  fmt/clippy/AArch64 remain pending too. After these commands pass, record the
  exact outputs and rerun independent review before claiming closure.

## Stop housekeeping (2026-12-29)

- `ipv6_udp_certificate_source_matches_go` needed a fully qualified provider
  name in the Rust test query. `Msg::pack` rejects the non-FQDN provider, so
  `tests/oracle.rs` now appends the final dot before packing. This is a test
  input correction; no production Rust code changed.
- Focused test, run in an isolated `unshare -Urnm` namespace with only `lo`
  enabled:
  `cargo test --offline --manifest-path rust/Cargo.toml -p agh-dnscrypt --test oracle ipv6_udp_certificate_source_matches_go -- --exact --nocapture`
  → PASS, 1 passed, 0 failed (0.38 s).
- Package gate, same namespace:
  `cargo test --offline --manifest-path rust/Cargo.toml -p agh-dnscrypt --all-targets -- --nocapture`
  → PASS, 33 unit + 8 oracle tests, 0 failed. Default parser differential:
  95,204 generated, 0 differences. Short hostile run: 96 TCP server packets,
  12 UDP probes (2 replies; 6 probes per construction), 12 client cases (4
  accepted), 0 differences.
- Workspace gate, with a temporary PATH adapter mapping `rootlesskit unshare
  -nm` to `unshare -Urnm` inside the outer loopback-only namespace:
  `cargo test --offline --manifest-path rust/Cargo.toml --workspace -- --nocapture`
  → PASS; all executed tests passed, including `agh-sys::services_same_as_go`.
  The pre-existing `real_stats_db` test remains ignored because it requires an
  AGH-created database. No skip flag was used.
- `cargo fmt -p agh-dnscrypt -- --check` → PASS. Workspace
  `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` → failed only
  on unrelated formatting in `crates/agh-user/tests/users.rs:222`; that file
  was not changed.
- `cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings`
  → PASS. `cargo check --offline --manifest-path rust/Cargo.toml -p agh-dnscrypt
  --target aarch64-unknown-linux-gnu` → PASS (0.51 s).
- Timed UDP/TCP hostile differential command:
  `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=1879181995 cargo test --offline --manifest-path rust/Cargo.toml -p agh-dnscrypt --test oracle hostile::hostile_packets_same_as_go -- --exact --nocapture`
  was interrupted by coordinator instruction after approximately 5 minutes
  (exit 130). Output had only reached `running 1 test`; no final counters or
  PASS are available. The required post-change 600-second fuzz remains open.
