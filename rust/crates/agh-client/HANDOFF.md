# agh-client

Scope 8 is in progress in worktree `.worktrees/s1-base` (`s1-base`). The crate
contains persistent client identifiers/storage, WHOIS, runtime source indexing,
address processing, and an IP set manager core. Focused crate gates now cover
the current address-processor close and WHOIS multi-address behavior. The crate
is still incomplete because the Linux IP set adapter and several Go-test-map
rows remain open.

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
  Go's asynchronous worker shutdown. A local test verifies close returns while
  an updater is blocked and the worker drains queued work asynchronously.
- WHOIS TCP dialing now tries all addresses returned by resolution; its new
  ordered-fallback test verifies that a failed address is followed by the next.

## Evidence

- `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` — PASS.
- `cargo test --manifest-path rust/Cargo.toml -p agh-client` — PASS: 15 unit,
  6 identity, 3 IP set, 7 storage; 0 doc tests. This includes the expanded
  `TestPersistent_EqualIDs` cases, all four clash kinds, link-local subnet
  lookup, name-order iteration, IP set manager core, asynchronous close, and
  WHOIS address fallback.
- `cargo clippy --manifest-path rust/Cargo.toml -p agh-client --all-targets
  -- -D warnings` — PASS.
- `cargo check --manifest-path rust/Cargo.toml --target
  aarch64-unknown-linux-gnu -p agh-client` — PASS.
- With worktree-local `GOCACHE` and `TMPDIR`, `go test -count=1
  ./rust/oracle/client` — PASS, 2.172s, including the nonblocking-close case.
- `cargo test --workspace` — BLOCKED in this runner: 7 `agh-dnscrypt` tests
  cannot bind/connect loopback sockets (`Operation not permitted`). Retrying
  through `rootlesskit unshare -nm` also fails before tests because `newuidmap`
  cannot write `uid_map` (`Operation not permitted`). No tests were skipped or
  changed.
- A1's read-only review found close blocking and first-address-only WHOIS
  dialing; both are now fixed and focused gates pass. Linux adapter and full
  review remain open. No full differential result, 600-second fuzz, or
  successful workspace gate is available yet.

## Remaining scope 8 work

- Add oracle-first cases for every still-partial row in
  `rust/oracle/client/GO-TEST-MAP.md`.
- Implement and verify a Linux netfilter backend for the IP set manager, plus
  the non-Linux unsupported boundary and Go oracle coverage.
- Complete the Go-facing differential path for the Rust client behavior,
  including runtime/address processing and persistent storage.
- Finish the complete upstream Go test map, 600-second differential fuzz,
  fmt/clippy/workspace/aarch64 checks, review, and merge.

## Rust consumer for client oracle goldens (pending verification)

Added tests/oracle.rs to read the existing rust/oracle/client/cases.jsonl and
golden.jsonl without changing either file. It replays public agh-client
identity/storage operations, DHCP-MAC lookup, DHCP/ARP runtime source
selection, and the WHOIS redirect fixture against the recorded Go output.
Client comparisons project only name, uid, and normalized ids, since the
crate's public PersistentClient has no settings, blocked-service, or upstream
fields. The six apply_filtering steps are explicitly excluded because
filtering settings are owned by another scope.

The test has not run yet because another agent holds the Cargo slot. Do not
report it as PASS until the focused Cargo test completes. If it is red, retain
the exact result and fix it only in a separately scoped production change.

The crate remains incomplete. Do not mark Scope 8 complete from this
checkpoint.
