# agh-dnscrypt

Scope 5 DNSCrypt is implemented in worktree `s5-dnscrypt`, pending independent
review and merge. The crate includes certificate/config, client, packet crypto,
padding/TCP framing, UDP/TCP resolver, and DNS stamp handling. The Go JSONL
oracle is unchanged.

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
  --nocapture`: PASS, 21 unit tests and 2 oracle tests; 98,476 generated
  parser cases, zero differences. Fixed both findings: TCP reads now enforce
  Go's 2-second first-frame and 8-second idle deadlines; client timeout now
  covers resolution, candidate connection attempts, and certificate exchange,
  trying each resolved address. Added localhost regression tests for a stalled
  first frame, idle timeout after a frame, fallback after a refused candidate,
  and timeout during a stalled certificate exchange.
- Post-review `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `cargo check --workspace --target aarch64-unknown-linux-gnu`: PASS. The
  600-second fuzz above predates the timeout changes and must be rerun.
- `cargo test --workspace`: BLOCKED at `agh-sys/tests/service.rs::services_same_as_go`.
  Exact environment failure: `[rootlesskit:parent] error: failed to setup UID/GID map: newuidmap 127614 [0 1000 1 1 100000 65536] failed: newuidmap: write to uid_map failed: Operation not permitted: exit status 1`; the test panicked at `crates/agh-sys/tests/service.rs:606` with `rootlesskit unshare -nm does not work here; set AGH_SKIP_NAMESPACE_TESTS=1 to skip`. No skip was set.
- The coordinator later ran the integrated workspace with a temporary
  native-userns adapter: 197 passed, 1 ignored, 27 suites, 62.05 s. Direct
  rootlesskit mode still fails at the UID/GID map.

## Go test audit notes

- Full upstream test-by-test map is in
  [`rust/oracle/dnscrypt/GO-TEST-MAP.md`](../../oracle/dnscrypt/GO-TEST-MAP.md):
  19 of 27 top-level tests mapped, 7 partial, and 1 not applicable. Exact
  remaining cases are listed there; they include the refused certificate-query
  path, direct client-level bad-nonce exchange, original OpenDNS fixture,
  complete config-created stamp assertions, the XSalsa display-string
  assertion, XChaCha response tamper rejection, and Cargo verification of the
  address-candidate regression. Go's unknown construction value has no safe
  Rust enum equivalent.
- Upstream module `github.com/AdguardTeam/dnscrypt@v0.0.3` verification:
  `go test ./...` PASS (56 tests, 7 packages); `go vet ./...` PASS (exit 0,
  no output). No Cargo or fuzz command was run during this audit.

- Ported coverage includes certificate marshal/decode/signature/date, config
  generation and stamps, key hex helpers, construction text, TXT escaping,
  certificate priority/invalid candidates, packet encryption/decryption,
  padding, nonce/magic rejection, UDP/TCP serving, TCP connection reuse, UDP
  truncation, and EDNS sizing.
- The upstream `dnscrypt-cert.opendns.txt` test fixture is not copied or edited;
  its certificate decode shape is covered by Go differential/generated fixtures.
  The upstream private closed-listener test has no direct Rust method because
  the Rust server owns cancellation and its socket; UDP/TCP shutdown and serving
  paths are tested instead.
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

No push or merge has happened. W1's TCP read-deadline and overall client timeout
findings were fixed in a local follow-up. The Go-test audit found that address
fallback must stop after a connection succeeds. The follow-up now continues to
another candidate only when dialing fails and adds
`plain_tcp_exchange_does_not_retry_after_connected_candidate_fails`; the new
regression awaits a Cargo slot. The final 600-second fuzz and W1's independent
re-review are pending. Benchmarking was not run; it is held for the
coordinator's solo M1/final benchmark slots.
