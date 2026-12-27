# agh-client

Scope 8 is in progress in worktree `.worktrees/s1-base` (`s1-base`). The crate
contains persistent client identifiers/storage, WHOIS, runtime source indexing,
address processing, and an IP set manager core. The evidence below covers the
committed implementation before the latest address-processor close and WHOIS
multi-address changes; both changes and their new tests still need Cargo
verification.

## Current implementation

- Persistent identifiers: Go parsing precedence (IP, prefix, MAC, ClientID),
  Go ordering, ClientID lowercase, supported `net.ParseMAC` forms.
- Storage: add/update/remove, UID preservation, conflict checks, find
  precedence, longest-prefix match, DHCP-MAC fallback, zone-less lookup.
- WHOIS: parser and field truncation, redirect handling, bounded TCP reads,
  cache and configurable resolver through a dialer trait.
- Runtime client information: Go source order/names and exact-IP index.
- Address processor: bounded queue, worker lifecycle, rDNS skip rules, WHOIS
  and update adapters, and close behavior.
- IP set manager core: Go-compatible configuration parsing, most-specific
  domain matching with catch-all fallback, address-family routing, persistent
  set deduplication, partial add counts, and a backend trait. A real Linux
  netfilter backend is not implemented yet.
- Address processor close now returns after closing the input queue, matching
  Go's asynchronous worker shutdown. Its new blocking-worker parity test has
  passed in the Go oracle but remains unverified in Rust.
- WHOIS TCP dialing now tries all addresses returned by resolution; its new
  ordered-fallback test remains unverified in Rust.

## Evidence

- `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` — PASS.
- `cargo test --manifest-path rust/Cargo.toml -p agh-client` — PASS: 13 unit,
  6 identity, 3 IP set, 7 storage; 0 doc tests. This includes the expanded
  `TestPersistent_EqualIDs` cases, all four clash kinds, link-local subnet
  lookup, name-order iteration, and the IP set manager core.
- `cargo clippy --manifest-path rust/Cargo.toml -p agh-client --all-targets
  -- -D warnings` — PASS.
- `cargo check --manifest-path rust/Cargo.toml --target
  aarch64-unknown-linux-gnu -p agh-client` — PASS.
- With worktree-local `GOCACHE` and `TMPDIR`, `go test -count=1
  ./rust/oracle/client` — PASS, 2.172s after adding the nonblocking-close case.
- `cargo test --workspace` — BLOCKED in this runner: 7 `agh-dnscrypt` tests
  cannot bind/connect loopback sockets (`Operation not permitted`). Retrying
  through `rootlesskit unshare -nm` also fails before tests because `newuidmap`
  cannot write `uid_map` (`Operation not permitted`). No tests were skipped or
  changed.
- The listed Rust test/clippy/fmt/aarch64 evidence predates the latest close
  change. No full differential result, 600-second fuzz, successful workspace
  gate, or clean independent review is available yet.

## Remaining scope 8 work

- Re-run Rust tests after the close change; fix any mismatches without
  weakening tests. Add oracle-first cases for every still-partial row in
  `rust/oracle/client/GO-TEST-MAP.md`.
- Make WHOIS connection attempts try all resolved addresses, as the Go dial
  path does, and verify the retry behavior.
- Implement and verify a Linux netfilter backend for the IP set manager, plus
  the non-Linux unsupported boundary and Go oracle coverage.
- Complete the Go-facing differential path for the Rust client behavior,
  including runtime/address processing and persistent storage.
- Finish the complete upstream Go test map, 600-second differential fuzz,
  fmt/clippy/workspace/aarch64 checks, review, and merge.

The crate remains incomplete. Do not mark Scope 8 complete from this
checkpoint.
