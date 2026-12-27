# agh-filtering handoff

Status: WIP. This crate currently ports the first runtime `CheckHost` slice.

## Implemented

- Go-compatible reason values and API names.
- Rule-list block and allow matching, hosts-syntax rules, client tags, and client identifiers.
- Legacy exact and wildcard address/CNAME rewrites.
- `$dnsrewrite` results for the URL filter rewrite variants.
- `/etc/hosts` style A/AAAA and PTR results, including mapped IPv6, family
  mismatches, and duplicate entries.
- Filter-list hosts rules for IPv4/IPv6, family mismatches, exact hostnames,
  subdomain non-matches, and multiple addresses for one hostname.
- Blocked-service rule matching with `agh-json::schedule::Weekly` pause checks.
- Pluggable Safe Browsing and parental checks with Go result IDs/text.
- Built-in Go-compatible Safe Search rules for Bing, DuckDuckGo, Ecosia, Google,
  Pixabay, Yandex, and YouTube, including Yandex address rule IDs/results.
- Ordering for legacy rewrites, system hosts, allow/block rules, blocked services, Safe Browsing, parental, and Safe Search.

## Evidence

- `cargo test --manifest-path rust/Cargo.toml -p agh-filtering -- --test-threads=1` —
  PASS, 16 unit and 4 integration tests. Tests compare all 13 fixed cases with
  Go goldens and a live Go runtime, plus fixed regressions for rewrite ordering,
  CNAME chains, trailing-dot domains, Safe Search result fields, hash-checker
  case/public-suffix behavior, `/etc/hosts` aliases, and a partial-day blocked
  service schedule around the current UTC time.
- `AGH_FUZZ_SECS=10 AGH_FUZZ_SEED=2026122601 cargo test --manifest-path
  rust/Cargo.toml -p agh-filtering --test oracle differential_filtering_fuzz
  -- --nocapture` — PASS, 4,762 generated cases, 0 differences, 10.01 seconds;
  the generator includes multi-rule legacy rewrite priority and CNAME chains.
- `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test --manifest-path
  rust/Cargo.toml -p agh-filtering --test oracle differential_filtering_fuzz
  -- --nocapture` — PASS, 260,364 generated cases, 0 differences, 600.01
  seconds. The source was frozen for the campaign.
- `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` — PASS.
- `cargo clippy --manifest-path rust/Cargo.toml -p agh-filtering --all-targets -- -D warnings` — PASS.
- `cargo test --manifest-path rust/Cargo.toml -p agh-filtering -- --test-threads=1` —
  PASS, 16 unit and 4 integration tests, including the partial-day live-Go
  schedule check.
- `cargo check --manifest-path rust/Cargo.toml -p agh-filtering --target aarch64-unknown-linux-gnu` — PASS.

Cargo test, clippy, and the aarch64 check were run through
`sh rust/tools/slot.sh cargo ...` with `RUSTUP_TOOLCHAIN=1.97` and
`CARGO_BUILD_JOBS=2`.

## Remaining work

- Add scope 7 schedule parity cases for explicit interval boundaries, named
  non-UTC zones, and DST transitions. A live-Go case now proves a partial UTC
  schedule around the current minute and populates an adjacent weekday when
  its two-hour interval crosses midnight.
- Port the built-in service catalog and per-client/global service settings.
- Port Safe Browsing and parental hash-prefix protocol/cache behavior; current
  `Checker` is a testable boundary only. The test stub covers normalized parent
  suffixes and common ICANN suffixes used by current cases, not a full public
  suffix database.
- Port Safe Search result caching and dynamic configuration update behavior.
- The fixed Go-golden corpus is covered. Finish every remaining row of
  `GO-TEST-MAP.md` that belongs in scope 7, including generated differential
  cases and error-path coverage.
- Port legacy rewrite precedence/exceptions and rule-list update/storage cases.
- Run full Go-test mapping, workspace tests, and workspace clippy.
- Independent review reported test-adapter case-folding, `/etc/hosts` alias,
  public-suffix, legacy rewrite ordering/chain/trailing-dot, and custom
  Safe Search result gaps. Fixes and direct Go regressions are present; there
  has not been an independent review of the final public-suffix regressions and
  clippy-only cleanup.

This handoff does not claim scope 7 parity or completion.
