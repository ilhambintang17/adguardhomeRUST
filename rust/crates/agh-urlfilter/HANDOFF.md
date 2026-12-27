# agh-urlfilter

Port DNS `github.com/AdguardTeam/urlfilter` v0.23.4. The DNS engine reads each
rule list as bytes and returns references into the stored snapshot.

## API for callers

- `DnsEngine::new(impl IntoIterator<Item = RuleList>)` builds the indexes.
- `RuleList::new(id: u64, text: impl Into<Box<[u8]>>)` stores list text.
- `DnsRequest::new(hostname: &[u8])` initializes request metadata. Callers set
  `rr_type`, client data, and GeoIP fields when available.
- `DnsEngine::match_request` and `match_request_into` find matching rules.
  `DnsResult::matched()` follows Go and does not count rewrite-only results.
- `DnsResult::dns_rewrites` applies exceptions; `dns_rewrites_all` returns all
  rewrites in match order.
- `NetworkRule::parse(text: &[u8], list_id: u64)` and `matches` support callers
  that hold a rule directly, such as blocked services.

## Go test audit

- A test-name inventory for all 96 top-level `Test*`/`Fuzz*` functions in
  upstream packages `urlfilter`, `rules`, and `filterlist` is in
  `rust/oracle/urlfilter/GO-TEST-MAP.md`. Each row is marked mapped, partial,
  or not applicable with a Rust counterpart or a scope reason. The map keeps
  web/source-domain and Go filterlist-storage APIs separate from DNS parity.
- Re-ran the three Go package suites with `-count=1`; all passed:
  `urlfilter` 0.007s, `rules` 0.009s, `filterlist` 0.047s. `go vet` for the
  same three packages exited 0 without diagnostics. Go fuzz tests ran
  their seed corpora under this command; the separate 600-second Rust
  differential evidence remains below.
- Added exact fixed differential inputs for the DNS-relevant portions of
  `TestEmptyNetworkEngine`, `TestMatchWhitelistRule`,
  `TestMatchImportantRule`, `TestNetworkRule_Match_ip`,
  `TestNetworkRule_agh1950`, and `TestNetworkRule_Match_simpleBasicRules`
  (including both GitHub false-positive hosts). Added the exact DNS-visible
  `TestParseCTags` inputs and all eight `TestParseClients` spellings with
  match outcomes. Added the two quoted-empty client parser inputs from
  `TestParseClients_invalid`, plus 16 DNS-visible matched-rule cases based on
  every `TestNetworkRule_negatesBadfilter` pair. DNS type modifiers stand in
  for web-only image requests; negative domains stand in for positive source
  domains because DNS requests have no source domain. `GO-TEST-MAP.md`
  documents these adaptations and all remaining partial/not-applicable
  boundaries, including Go option introspection methods without a Rust API.
  The updated fixed corpus has 5,866 inputs and 0 differences against Go.
- Differential cases cover the DNS engine tests for priority, hostname and
  hosts-file results, protocol and regexp rules, multiple IPs, tags, clients,
  response country and ASN, badfilter, DNS type, slash, and rewrite ordering.
  `FuzzDNSEngine_Match` behavior is covered by the fixed-seed differential
  generator, which exercises engine, rule, and regexp inputs.
- `rules/match_test.go::TestGetDNSBasicRule` is covered by a DNS-engine case
  with block, allow, important, and stealth rules. The web-request
  `TestNewMatchingResult` and `TestMatchingResult_GetCosmeticOption` have no
  DNS-engine equivalent and remain outside this crate's scope.
- Network rule cases for modifiers, badfilter, regex translation, and DNS
  rewrites are represented in the fixed corpus and differential generator.
  Source-domain matching is outside DNS engine scope because `DNSRequest` has
  no source URL or source hostname.

## ADR coverage

- ADR-006: list text remains in per-list byte buffers with `u32` rule ranges.
  The shortcut index reproduces Go's five-byte window selection and match
  ordering. Plain patterns are matched directly; compiled regexes use a bounded
  cache. The oracle checks both selected rewrites and `DNSRewritesAll` order.
- ADR-013: the Go RE2 syntax translator and Go-compatible case folding remain
  differential-tested. Fuzz regressions cover open-ended nested repetition and
  inline flag scope across alternation. The final 600-second run had no
  differences.

## Verification

- Go reference packages: `go test -count=1 github.com/AdguardTeam/urlfilter
  github.com/AdguardTeam/urlfilter/rules
  github.com/AdguardTeam/urlfilter/filterlist` — PASS.
- From the pinned Go module cache, `rtk proxy go test -count=1 . ./rules
  ./filterlist` — PASS (`.`, 0.009s; `./rules`, 0.009s; `./filterlist`,
  0.048s). `rtk proxy go vet . ./rules ./filterlist` — PASS, no diagnostics.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-followup AGH_FUZZ_SECS=0 AGH_FUZZ_SEED=2026122601 cargo test --manifest-path rust/Cargo.toml -p agh-urlfilter --test oracle -- --nocapture` — PASS; 5,866 fixed, 0 differences, 0 generated.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-followup cargo test --manifest-path rust/Cargo.toml -p agh-urlfilter --all-targets` — PASS; 3 match tests, the differential oracle, and example test target passed.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 cargo fmt --manifest-path rust/Cargo.toml --all --check` — PASS.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-followup cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings` — PASS.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-followup cargo check --manifest-path rust/Cargo.toml --workspace --target aarch64-unknown-linux-gnu` — PASS.
- Per-rule RSS and query timing used the identical synthetic 100,000-rule list
  `||adN.blocked.example^`, with five alternating Go/Rust release runs and no
  concurrent builds. Both used `RUSTUP_TOOLCHAIN=1.97`,
  `CARGO_BUILD_JOBS=2`, and worktree-local `TMPDIR=rust/target/tmp-urlfilter-a1-current`;
  Go also used `GOCACHE=rust/target/go-cache-urlfilter-a1-current`. The exact
  command tails were `sh rust/tools/slot.sh --solo go run
  ./rust/oracle/urlfilter --bench-rules=100000` and `sh
  rust/tools/slot.sh --solo cargo run --release --manifest-path rust/Cargo.toml
  -p agh-urlfilter --example memory_per_rule -- 100000`.
  Rust measured `/proc/self/smaps_rollup` RSS after indexing and one hit pass;
  bytes/rule is `(warmed_kib - baseline_kib) * 1024 / 100000`, matching Go's
  calculation. Each pair (Go; Rust) recorded:
  1. `baseline/warmed KiB 8120/668640; 6763.72 B/rule; cold/hit/miss ns
     16505.4/3653.5/1525.7`; `2660/18132; 158.43 B/rule;
     373.1/388.2/365.6`.
  2. `7964/680668; 6888.49 B/rule; 16601.2/3535.5/1565.3`;
     `2680/18112; 158.02 B/rule; 392.6/401.8/388.7`.
  3. `8004/674424; 6824.14 B/rule; 16667.7/3540.0/1496.0`;
     `2704/18100; 157.66 B/rule; 397.2/380.0/393.8`.
  4. `8140/691580; 6998.43 B/rule; 16867.8/3569.3/1670.7`;
     `2688/18044; 157.25 B/rule; 395.3/386.1/355.3`.
  5. `8008/679476; 6875.83 B/rule; 16365.6/3391.7/1459.8`;
     `2628/18140; 158.84 B/rule; 383.2/372.8/357.5`.
  Medians: Go `679476 KiB`, `6875.83 B/rule`, `16601.2/3540.0/1525.7 ns`
  cold/hit/miss; Rust `18112 KiB`, `158.02 B/rule`,
  `392.6/386.1/365.6 ns`. Rust used 43.51x fewer RSS bytes per rule on this
  corpus; this synthetic result does not replace the coordinator's final
  multi-scenario benchmark.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-followup AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test --manifest-path rust/Cargo.toml -p agh-urlfilter --test oracle -- --nocapture` — PASS; 5,866 fixed, 3,752,928 generated, 0 differences, 600.011494471s fuzz time, test total 601.06s.
- Plain `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-followup cargo test --manifest-path rust/Cargo.toml --workspace` — BLOCKED at `agh-sys/tests/service.rs::services_same_as_go`: `[rootlesskit:parent] error: failed to setup UID/GID map: newuidmap 385838 [0 1000 1 1 100000 65536] failed: newuidmap: write to uid_map failed: Operation not permitted`; test then panicked with `rootlesskit unshare -nm does not work here; set AGH_SKIP_NAMESPACE_TESTS=1 to skip`. No skip variable was set.
- Full workspace suite — PASS with a temporary adapter in `rust/target/tmp-urlfilter-followup/bin/rootlesskit`:
  ```sh
  #!/bin/sh
  if [ "$1" = unshare ] && [ "$2" = -nm ]; then
      shift 2
      exec /usr/bin/unshare -Urnm "$@"
  fi
  exec /usr/bin/rootlesskit "$@"
  ```
  Timed command: `rtk proxy /usr/bin/time -p env PATH=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-followup/bin:$PATH RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-followup cargo test --manifest-path rust/Cargo.toml --workspace`. All 151 tests and doc tests passed, including `services_same_as_go`; no tests were skipped. `/usr/bin/time`: `real 55.69`, `user 56.97`, `sys 20.84`.

## Remaining work

- The per-rule synthetic memory and timing check above is complete. The
  coordinator still owns the final multi-scenario benchmark and its median
  comparisons against the full Go binary and `goslice`.
- Independent review is pending. Do not treat this handoff as a review.
- Direct workspace execution still hits the host UID-map permission above; the same full suite passes with the temporary native-unshare adapter.

## Go-specific behavior to preserve

- Go omits the last five-byte window and revisits repeated windows. The index
  and query path reproduce both behaviors.
- `FillRequestForHostname` preserves hostname case in URL shortcuts, so a
  case-insensitive rule can fail the shortcut before reaching its regexp.
- `badfilter` compares every exclusion with the full list. Distinct exclusions
  can restore a rule; Go's comparison omits `dnstype`, `denyallow`, and
  `dnsrewrite`.
- Go's DNS rewrite exceptions for MX, SRV, SVCB, and HTTPS compare pointer
  identity. Equal values from separately parsed rules do not necessarily
  disable one another.
