# agh-client

Scope 8: `internal/client` with the parts of `whois`, `rdns` and `arpdb` it
needs. Linux netfilter IPSET belongs to scope 10 and is left as it was.

## Done

- `Storage` (all methods take `&self`): persistent index, Go error texts and
  clash order, `FindParams::parse`, `find`, `find_loose`, runtime clients
  (ARP reload and periodic thread, hosts updates, lazy DHCP, `update_dhcp`,
  `update_address` without WHOIS for persistent IP or subnet matches), custom
  upstream manager, tags and upstream validation, `apply_client_filtering`.
- `PersistentClient` carries tags, upstreams and filtering settings; blocked
  services and the safe search rewriter are opaque (`Opaque`).
- `rdns::Rdns` (cached, over `Exchanger`), `whois::Resolver` (values handled as
  bytes, read limit is an error, one deadline per TCP query), address processor.

## Traits the integrator implements

- `ClientDhcp` (scope DHCP): leases, `host_by_ip`, `mac_by_ip`.
- `ArpSource`: wrap `agh_os::arpdb::ArpDb`; `refresh` is synchronous, so call
  the async refresh with `tokio::runtime::Handle::block_on` (it runs on the
  storage thread or the caller of `reload_arp`, not on a runtime worker).
- `ClientUpstreams`: parse, build and clear `agh_dnsproxy` configurations.
- `FilterSettings`: implement for the filtering settings of a request.
- `rdns::Exchanger`, `whois::WhoisDialer` (`TcpWhoisDialer` uses the system
  resolver; Go dials through its own DNS server).
- `StorageConfig::hosts`: a channel of `agh_base::hostsfile::DefaultStorage`.

`agh_dnsforward::Clients` (branch `s1-os`, `src/deps.rs`) cannot be implemented
here without a dependency cycle risk, so the integrator adds a newtype around
`Arc<Storage>`: `custom_upstream(client_id, ip)` returns
`storage.custom_upstream_config(client_id, &Addr::from(ip))`, downcast with
`.and_then(|c| c.downcast::<CustomUpstreamConfig>().ok())`. An `IpAddr` has no
zone. `Filtering::apply_additional_filtering` calls
`apply_client_filtering`. `Arc<Storage>` is the `AddressUpdater` of
`DefaultAddrProc`; `dnsforward::AddrProcessor` wraps its `process`. Go's
address processor uses cache size 10000, TTL 1 h, WHOIS defaults
(`ResolverConfig::default`) and `private_subnets` of the server.

## Differences from Go

- `FindParams.Set` panics in Go for some 59-byte texts (for example `a` 59
  times): `IsValidMACString` accepts and `ParseMAC` rejects. Rust treats them as
  not a MAC (candidate for `KNOWN_BUGS.md`).
- `find_loose` by zoneless address: Go takes any match in map order, Rust the
  lowest address.
- Go dereferences nil in `CustomUpstreamConfig` before
  `UpdateCommonUpstreamConfig`; Rust builds with default settings.
- Copied from Go: a DHCP lease ends `find_loose` even without a client for it.

## Evidence

- `tests/gotests.rs`: all 102 Go cases, 412 operations, 0 differences.
- `tests/oracle.rs`: the 5 client scripts, including filtering settings.
- `tests/fuzz.rs` with `rust/oracle/client/diff`: storage, identifier parsers
  and WHOIS; `AGH_FUZZ_SECS=600`. Last run: seed 1229, 269055 cases, 10044657 operations, 0 differences
  (63 map-order `find_loose` answers skipped).
- `fmt --check`, `clippy -p agh-client --all-targets -- -D warnings`,
  `cargo test -p agh-client`, aarch64 `cargo check -p agh-client`: passed.

DHCP refresh serialization follow-up:

- Go `Storage.UpdateDHCP` reads `DHCP.Leases()` while holding the storage
  mutex. Rust now holds its state mutex before reading the lease snapshot too,
  so concurrent refreshes cannot apply older data after newer data.
- `rust/oracle/client/address_processing_test.go::TestClientUpdateDHCPSerializesLeaseReads`
  uses a start gate for the second refresh while the first is blocked in
  `Leases`; it passed three focused runs and the full Go oracle package.
- `storage::tests::update_dhcp_holds_state_lock_while_reading_leases` uses a
  private snapshot closure and `try_lock` to verify lock ownership without a
  scheduling window. It failed RED when the closure ran before the state lock
  and passed GREEN after restoring the Go-compatible lock order.
- Exact Rust commands: `cargo test -p agh-client --lib
  storage::tests::update_dhcp_holds_state_lock_while_reading_leases -- --exact
  --nocapture` (RED: 0 passed, 1 failed; GREEN: 1 passed).
- Final package gates passed after the regression change: `GOCACHE=/tmp/agh-client-gocache
  RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh rust/tools/slot.sh cargo test
  --manifest-path rust/Cargo.toml -p agh-client --all-targets` (26 unit, 1
  short fuzz, 1 Go cases, 6 identity, 5 IPSET, 1 oracle, 9 storage tests);
  `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh rust/tools/slot.sh cargo fmt
  --manifest-path rust/Cargo.toml -p agh-client -- --check`,
  `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh rust/tools/slot.sh cargo
  clippy --manifest-path rust/Cargo.toml -p agh-client --all-targets --
  -D warnings`, and `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh
  rust/tools/slot.sh cargo check --manifest-path rust/Cargo.toml -p agh-client
  --target aarch64-unknown-linux-gnu` passed. The initial all-targets run without
  a temporary `GOCACHE` could not write the host Go cache; the rerun above passed.
- The final 600-second differential fuzz run is still pending independent
  review of this change.

DHCP panic-path ordering follow-up:

- Go `internal/client/storage.go:375-380` calls `clearSource(SourceDHCP)` before
  `s.dhcp.Leases()`. Rust's `update_dhcp_with` currently invokes the lease
  provider before clearing the source, while holding the same state lock.
- Added test-only regression
  `storage::tests::update_dhcp_clears_stale_source_before_panicking_lease_provider`.
  It catches the provider panic and checks that stale DHCP data is gone while a
  separate ARP source survives. An independent review flagged that the first
  version called the private helper directly; it now installs a panicking
  `ClientDhcp` provider and exercises public `Storage::update_dhcp()` instead.
  Production order now matches Go: under the existing state lock, Rust clears
  the DHCP source before calling the provider. The coordinator has not yet run
  the focused RED/GREEN checks on the test-first and source commits.
- The coordinator's bbolt fuzz campaign currently owns the Cargo lane. After
  release, rerun the focused regression against the test-first commit for RED,
  then against the source commit for GREEN, followed by package gates and the
  required post-change 600-second differential fuzz campaign.

The upstream parser in the tests is a fake that only rejects `bad://`; the real
parser's error texts are not covered.

## Not verified

- IPSET on a real kernel or in a privileged namespace (scope 10).
- Threaded shutdown under load, the TCP WHOIS dialer against a live socket, and
  any integration with dnsforward, DHCP or filtering.
- Workspace-wide test and clippy.
- The post-change 600-second differential fuzz run is pending independent
  review of the deterministic lock-order regression.

## IPSET notes (unchanged)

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
