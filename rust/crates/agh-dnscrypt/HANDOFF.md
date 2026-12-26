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
- `cargo test --workspace`: BLOCKED at `agh-sys/tests/service.rs::services_same_as_go`.
  Exact environment failure: `[rootlesskit:parent] error: failed to setup UID/GID map: newuidmap 127614 [0 1000 1 1 100000 65536] failed: newuidmap: write to uid_map failed: Operation not permitted: exit status 1`; the test panicked at `crates/agh-sys/tests/service.rs:606` with `rootlesskit unshare -nm does not work here; set AGH_SKIP_NAMESPACE_TESTS=1 to skip`. No skip was set.

## Go test audit notes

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
the coordinator to merge. Temporary test directories were removed.

## Review/merge status

No push or merge has happened. Request an independent DNSCrypt review before
merge. Benchmarking was not run; it is held for the coordinator's solo M1/final
benchmark slots.
