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
  match outcomes. `GO-TEST-MAP.md` documents these cases and explains every
  remaining partial/not-applicable boundary, including the exported Go option
  introspection methods that have no Rust API. The updated fixed corpus has
  5,848 inputs and 0 differences against Go.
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
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-audit-600s AGH_FUZZ_SECS=0 AGH_FUZZ_SEED=2026122601 cargo test --manifest-path rust/Cargo.toml -p agh-urlfilter --test oracle -- --nocapture` — PASS; 5,848 fixed, 0 differences, 0 generated.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-audit-600s cargo test --manifest-path rust/Cargo.toml -p agh-urlfilter --all-targets` — PASS; 3 match tests, the oracle, and example test target passed.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 cargo fmt --manifest-path rust/Cargo.toml --all --check` — PASS.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-audit-600s cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings` — PASS.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-audit-600s cargo check --manifest-path rust/Cargo.toml --workspace --target aarch64-unknown-linux-gnu` — PASS.
- `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-audit-600s AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test --manifest-path rust/Cargo.toml -p agh-urlfilter --test oracle -- --nocapture` — PASS; 5,848 fixed, 3,743,328 generated, 0 differences, 600.005001062s fuzz time, test total 600.89s.
- Plain `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-audit-600s cargo test --manifest-path rust/Cargo.toml --workspace` — BLOCKED at `agh-sys/tests/service.rs::services_same_as_go`: `[rootlesskit:parent] error: failed to setup UID/GID map: newuidmap 201736 [0 1000 1 1 100000 65536] failed: newuidmap: write to uid_map failed: Operation not permitted`; test then panicked with `rootlesskit unshare -nm does not work here; set AGH_SKIP_NAMESPACE_TESTS=1 to skip`. No skip variable was set.
- Full workspace suite — PASS with a temporary adapter in `rust/target/tmp-urlfilter-audit-600s/bin/rootlesskit`:
  ```sh
  #!/bin/sh
  if [ "$1" = unshare ] && [ "$2" = -nm ]; then
      shift 2
      exec /usr/bin/unshare -Urnm "$@"
  fi
  exec /usr/bin/rootlesskit "$@"
  ```
  Command: `rtk proxy env PATH=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-audit-600s/bin:$PATH RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-audit-600s cargo test --manifest-path rust/Cargo.toml --workspace`. No tests were skipped; `services_same_as_go` and all workspace tests passed.

## Remaining work

- The coordinator owns the solo benchmark window. Per-rule memory and
  performance measurement have not been run here.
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
