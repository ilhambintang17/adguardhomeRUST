# agh-filtering handoff

Status: WIP. This crate currently ports the first runtime `CheckHost` slice.

## Implemented

- Go-compatible reason values and API names.
- Rule-list block and allow matching, hosts-syntax rules, client tags, and client identifiers.
- Legacy exact and wildcard address/CNAME rewrites.
- `$dnsrewrite` results for the URL filter rewrite variants.
- `/etc/hosts` style exact host results.
- Blocked-service rule matching with `agh-json::schedule::Weekly` pause checks.
- Pluggable Safe Browsing, parental, and Safe Search checks with Go result IDs/text.
- Ordering for legacy rewrites, system hosts, allow/block rules, blocked services, Safe Browsing, parental, and Safe Search.

## Evidence

- `cargo test --manifest-path rust/Cargo.toml -p agh-filtering` — PASS, 12 unit tests.
- `cargo fmt --manifest-path rust/Cargo.toml --all` — PASS.
- `cargo clippy --manifest-path rust/Cargo.toml -p agh-filtering --all-targets -- -D warnings` — PASS.

All Cargo commands used `rust/tools/slot.sh` with `RUSTUP_TOOLCHAIN=1.97` and
`CARGO_BUILD_JOBS=2`.

## Remaining work

- Add scope 7 schedule parity cases for partial-day boundaries and time-zone
  changes. The current test covers an always-paused full-week schedule.
- Port the built-in service catalog and per-client/global service settings.
- Port Safe Browsing and parental hash-prefix protocol/cache behavior; current
  `Checker` is a testable boundary only.
- Port Safe Search providers and their cache/update behavior; current provider
  behavior is supplied by a trait.
- Add the Rust differential oracle against all `rust/oracle/filtering` cases and
  finish every row of `GO-TEST-MAP.md` that belongs in scope 7.
- Port legacy rewrite precedence/exceptions and rule-list update/storage cases.
- Run full Go-test mapping, differential fuzz for 600 seconds, `fmt --check`,
  workspace tests, workspace clippy, and the aarch64 check.
- Independent review is pending.

This handoff does not claim scope 7 parity or completion.
