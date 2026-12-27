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
- Added, pending validation while the coordinator holds the build lane: `doh_listener_uses_trailing_slash_path_client_id` sends `/dns-query/kid/` to the real DoH listener and expects `REFUSED`; the Go source baseline is `TestClientIDFromDNSContextHTTPS/clientid_slash` (route pattern `GET /dns-query/{ClientID}/`, PathValue `cli`, expected `cli`). The Go JSONL runtime oracle cannot carry `http.Request.Pattern`, so this existing source test is the exact Go oracle; no Go production/test file or recorded fixture was changed.
- Added, pending validation: `client_id_transport_extracts_a_path_segment_before_trailing_slash` checks `Transport::from_connection` and ClientID resolution. The current parser likely returns no path ID for `/dns-query/kid/`; this expected RED is not yet verified because Cargo is held. Exact first Go baseline command after release: `go test -count=1 ./internal/dnsforward -run '^TestClientIDFromDNSContextHTTPS/clientid_slash$'`.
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

## Stop checkpoint 2026-12-28

- Worktree `s1-os` is at WIP test-only commit `749d2286`. It adds direct
  trailing-slash ClientID and real DoH listener cases; no production change was
  made in that commit. The Go source baseline and both new Rust tests were not
  run before stop, so do not claim RED/GREEN or updated parity from them.
- The earlier crate tests and 600 s differential listed above are author-run
  evidence, not coordinator reruns. Review found `rust/MAP.md` and the Go test
  map stale before this stop; the commit updates the crate Go map/HANDOFF only.
- Workspace `uid_map` and aarch64 C compiler blockers remain. Timeout and
  cancellation parity remain unverified; their exact private-API test seam is
  recorded above. No merge to `rust-rewrite` has happened.
