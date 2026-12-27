# agh-client

Scope 8 is in progress in worktree `.worktrees/s1-base` (`s1-base`). The crate
contains persistent client identifiers/storage plus initial WHOIS, runtime
source indexing, and address-processing implementations. The newer modules
have not yet been compiled or tested; do not treat the earlier crate test as
evidence for them.

## Implemented, verification pending

- Persistent identifiers: Go parsing precedence (IP, prefix, MAC, ClientID),
  Go ordering, ClientID lowercase, supported `net.ParseMAC` forms.
- Storage: add/update/remove, UID preservation, conflict checks, find
  precedence, longest-prefix match, DHCP-MAC fallback, zone-less lookup.
- WHOIS: parser and field truncation, redirect handling, bounded TCP reads,
  cache and configurable resolver through a dialer trait.
- Runtime client information: Go source order/names and exact-IP index.
- Address processor: bounded queue, worker lifecycle, rDNS skip rules, WHOIS
  and update adapters, and close behavior.

## Evidence

- `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test
  --manifest-path rust/Cargo.toml -p agh-client` — PASS, 13 unit + 6 identity
  + 4 storage tests; doc tests 0. This compiled and exercised the current
  WHOIS, runtime, and address-processor modules.
- `cargo fmt --manifest-path rust/Cargo.toml -p agh-client -- --check` — PASS
  on the current source.
- `cargo clippy --manifest-path rust/Cargo.toml -p agh-client --all-targets
  -- -D warnings` — PASS on the current source.
- After those PASS results, the identity test was expanded to all 15 upstream
  `TestPersistent_EqualIDs` cases and storage tests were added for all four
  clash kinds, link-local subnet lookup, and name-order iteration. These
  additions have not been formatted or run yet; the counts above do not cover
  them.
- `go test ./...` in `rust/oracle/client` passed before the latest Rust-only
  module additions. No current full differential result, 600-second fuzz,
  workspace gate, aarch64 check, or independent review is available.

## Remaining scope 8 work

- Compile and test all current modules; fix any mismatches without weakening
  tests. Add oracle-first cases for every still-partial row in
  `rust/oracle/client/GO-TEST-MAP.md`.
- Implement ipset behavior and its usable platform boundary; it is not
  implemented yet.
- Complete the Go-facing differential path for the Rust client behavior,
  including runtime/address processing and persistent storage.
- Finish the complete upstream Go test map, 600-second differential fuzz,
  fmt/clippy/workspace/aarch64 checks, review, and merge.

The crate remains incomplete. Do not mark Scope 8 complete from this
checkpoint.
