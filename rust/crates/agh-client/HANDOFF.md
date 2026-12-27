# agh-client

Scope 8 is in progress in worktree `.worktrees/s1-base` (`s1-base`). The crate
contains persistent client identifiers/storage, WHOIS, runtime source indexing,
address processing, and an IP set manager core. Focused crate gates now cover
the current address-processor close and WHOIS multi-address behavior. The crate
is still incomplete because the Linux IPSET adapter has not been tested against
a real kernel and several Go-test-map rows remain open.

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
  set deduplication, partial add counts, and a backend trait. A Linux IPSET
  netfilter backend is now authored in `src/ipset_linux.rs`: it uses safe
  `nix` netlink socket APIs, encodes list/header/add requests, decodes set
  properties, routes additions to IPv4/IPv6 sockets, and attempts both closes.
  The system factory also skips empty config and treats `EPROTONOSUPPORT` as
  the optional-feature absence handled by Go. The coordinator reran the full
  package and its fake-wire tests successfully; a real kernel/IPSET namespace
  test is still unverified.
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
- Run the kernel-free IPSET wire, list/header decoding, family-routing,
  absent-family fallback, and joined-close tests. Coordinator reran them as
  part of 23 unit, 5 manager IPSET, and the full package pass. The real backend
  has not been exercised against a kernel or in a privileged namespace.
- Verify the non-Linux unsupported boundary under a non-Linux target and add
  tests for netlink ACK/error/sequence/multipart state and factory
  `EPROTONOSUPPORT` injection.

Decoder flag regression:

- `attribute_decoder_rejects_nested_network_order_flag_combination` was RED
  against the prior decoder, then passed after rejecting attributes with both
  `NLA_F_NESTED` and `NLA_F_NET_BYTEORDER`. The exact focused command was
  `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/tmp/adguardrust-s1-base-ipset-decoder-a2
  rtk sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p
  agh-client ipset::ipset_linux::tests::attribute_decoder_rejects_nested_network_order_flag_combination
  -- --exact` (1 selected, 1 passed after the fix). This is a local result
  now independently rerun by the coordinator as part of the full package
  test.
- Coordinator ran the full package after the decoder and lint changes: 23 unit,
  6 identity, 5 IPSET, 1 oracle, and 7 storage tests passed. `fmt --check`,
  clippy `-D warnings`, and aarch64 check passed. The fake-wire adapter tests
  do not establish real kernel behavior; namespace/kernel validation remains
  unverified.
- Complete the Go-facing differential path for the Rust client behavior,
  including runtime/address processing and persistent storage.
- Finish the complete upstream Go test map, 600-second differential fuzz,
  fmt/clippy/workspace/aarch64 checks, review, and merge.

## Rust consumer for client oracle goldens

Added tests/oracle.rs to read the existing rust/oracle/client/cases.jsonl and
golden.jsonl without changing either file. It replays public agh-client
identity/storage operations, DHCP-MAC lookup, DHCP/ARP runtime source
selection, and the WHOIS redirect fixture against the recorded Go output.
Client comparisons project only name, uid, and normalized ids, since the
crate's public PersistentClient has no settings, blocked-service, or upstream
fields. The six apply_filtering steps are explicitly excluded because
filtering settings are owned by another scope.

On the original test-only commit, the focused consumer test was RED: the Go
golden quotes duplicate IP diagnostics, while Rust's Debug output for Addr did
not. The production follow-up now quotes IP and subnet diagnostic values like
Go's %q; the same golden consumer covers both conflicts.

Local verification after that fix:

- Focused consumer:
  RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh rust/tools/slot.sh cargo test
  --manifest-path rust/Cargo.toml -p agh-client --test oracle
  representable_golden_client_cases_match_public_api -- --exact — 1 passed.
- Full agh-client package: 15 unit, 6 identity, 3 IP set, 1 oracle, and 7
  storage tests passed; 0 doc tests.
- cargo fmt --manifest-path rust/Cargo.toml --all -- --check — passed.
- cargo clippy --manifest-path rust/Cargo.toml -p agh-client --all-targets
  -- -D warnings — passed.
- cargo check --manifest-path rust/Cargo.toml -p agh-client --target
  aarch64-unknown-linux-gnu — passed.

These earlier local results were rerun by the coordinator below. No golden
rows changed.

Coordinator rerun on branch `s1-base` after the IPSET backend, decoder guard,
lockfile, and lint cleanup: `cargo test --offline --manifest-path rust/Cargo.toml
-p agh-client --all-targets` passed 23 unit, 6 identity, 5 IPSET, 1 oracle, and
7 storage tests. `cargo fmt --manifest-path rust/Cargo.toml -p agh-client --
--check`, `cargo clippy --offline --manifest-path rust/Cargo.toml -p agh-client
--all-targets -- -D warnings`, and `cargo check --offline --manifest-path
rust/Cargo.toml -p agh-client --target aarch64-unknown-linux-gnu` all passed.
The coordinator first saw two formatting diffs and two clippy warnings from
the new adapter; those were fixed and the final rerun was clean. Real kernel
namespace behavior, the complete Go map, a client 600-second differential, and
workspace integration remain unverified.

The crate remains incomplete. Do not mark Scope 8 complete from this
checkpoint.
