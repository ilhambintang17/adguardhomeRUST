# agh-net

`internal/aghnet` and `internal/aghtls`.

## Implemented

- Interfaces, hosts, ignore rules, static IP checks and writes, and networking utilities.
- TLS PEM parsing, X.509 parsing and chain verification, private-key parsing, TLS config loading, `DefaultManager`, and cipher handling.
- X.509 chain checks include DNS/IP/email/URI name constraints, certificate policy constraints, and Go's distrusted SPKI set. Certificate PEM blocks with headers are skipped like Go.
- `ExtendedTlsConfig` and `KeyPair` debug output redact private key material; manager shutdown shuts down its watcher.
- RSA and ECDSA use `num-bigint` only for public operations (key checks and verification), not signing.

## Verification on A2 worktree

- `cargo test -p agh-net --lib --test tls`: passed, 11 unit tests and 7 TLS integration tests.
- `cargo test -p agh-net --test net set_static_ip`: passed; writes only to a temporary file.
- `cargo test -p agh-net --test net`: 6 passed, `local_cases_as_go` blocked when the sandbox denied binding `127.0.0.1:0` (`socket: operation not permitted`).
- Differential fuzz passed with 0 mismatches: TLS 601.77 s, net text parsers 601.38 s, hosts files 612.40 s.
- `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`: passed.
- `cargo test --workspace`: stopped in unrelated `agh-dnscrypt` tests; 7 local UDP/TCP bind/connect cases failed with `Operation not permitted`. `agh-base` and `agh-bbolt` tests preceding that point passed.
- `cargo check --target aarch64-unknown-linux-gnu`: blocked because `aws-lc-sys` could not find `aarch64-linux-gnu-gcc`.
- Review follow-up: the reported leading-dot DNS mismatch is a false positive for commit `b7c9ea7f`. In `src/tls/verify.rs:490-497`, `dns_within` returns `name.ends_with(&constraint)` when the constraint starts with `.`, so `api.example.test` matches `.example.test` while the apex does not. `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 cargo test -p agh-net --lib email_and_uri_constraints_allow_matching_domains_and_ports` passed; that regression exercises the same matcher through email and URI constraints. No code change or additional fuzz run was needed.

## Review fixes (chain verification)

- `src/tls/policy.rs` ports Go's RFC 9618 policy graph; policies are the raw OID contents. `src/tls/constraints.rs` ports `constraints.go` (order of checks, error texts, URI hosts, wildcard exclusions).
- Also now as Go: policy mappings are not validated, `\x` in an unquoted mailbox takes any byte, `alreadyInChain` stops on a missing SAN, IPv4-mapped host names print as IPv4, `Time::now` reads one clock.
- `tests/chain.rs` with `rust/oracle/x509chain` compares `verify` on random chains (policy, names, mixed): 0 differences. `AGH_FUZZ_SECS` runs each profile that long.
- Vacuous tests rewritten; each fails with its check removed (checked by removing it).
- On this worktree: `cargo test -p agh-net -p agh-user`, `clippy --workspace --all-targets -- -D warnings`, `fmt --check` and `cargo check --target aarch64-unknown-linux-gnu -p agh-net -p agh-user` passed. This replaces the aarch64 and `local_cases_as_go` blocks above.

## Remaining limitations / integration needs

- Of more than 12 name constraints of one kind that differ only in case, Go's unstable sort may keep another one than this port; only the constraint quoted in the error can differ.
- The chain differential signs with Ed25519 only; RSA, ECDSA and ML-DSA signatures are covered by the corpus and unit tests.
- System trust store behavior on actual hosts, `/opt/etc/ssl/certs`, `interfaces()`, and zone handling in `check_port` still need comparison with Go.
- `CheckOtherDHCP` needs Scope 6's DHCP packet codec.
- `ParseBootstraps` and `UpstreamHTTPVersions` depend on `agh-dnsproxy` upstream types. They were not added here to avoid a dependency cycle; the coordinator must connect them when the DNS proxy API is ready.
- `gateway_ip` and `set_static_ip` were not run against a real system; only the temporary-file write path is tested.
