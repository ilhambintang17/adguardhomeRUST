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

- `cargo test --manifest-path rust/Cargo.toml -p agh-filtering` — PASS, 15 unit
  tests and one integration test. The integration test compares all 13 fixed
  `rust/oracle/filtering` cases with their Go goldens.
- `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` — PASS.
- `cargo clippy --manifest-path rust/Cargo.toml -p agh-filtering --all-targets -- -D warnings` — PASS.
- `cargo check --manifest-path rust/Cargo.toml -p agh-filtering --target aarch64-unknown-linux-gnu` — PASS.

Cargo test, clippy, and the aarch64 check were run through
`sh rust/tools/slot.sh cargo ...` with `RUSTUP_TOOLCHAIN=1.97` and
`CARGO_BUILD_JOBS=2`.

## Remaining work

- Add scope 7 schedule parity cases for partial-day boundaries and time-zone
  changes. The current test covers an always-paused full-week schedule.
- Port the built-in service catalog and per-client/global service settings.
- Port Safe Browsing and parental hash-prefix protocol/cache behavior; current
  `Checker` is a testable boundary only.
- Port Safe Search result caching and dynamic configuration update behavior.
- The fixed Go-golden corpus is covered. Finish every remaining row of
  `GO-TEST-MAP.md` that belongs in scope 7, including generated differential
  cases and error-path coverage.
- Port legacy rewrite precedence/exceptions and rule-list update/storage cases.
- Run full Go-test mapping, differential fuzz for 600 seconds, `fmt --check`,
  workspace tests, and workspace clippy.
- Independent review is pending.

This handoff does not claim scope 7 parity or completion.
