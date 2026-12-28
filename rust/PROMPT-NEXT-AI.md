# Prompt handoff: continue AdGuard Home Go → Rust

Paste this prompt into the next AI session. Continue from the current Git state; do not redo completed work.

## Goal

Rewrite the AdGuard Home core from Go to Rust until every applicable requirement in the repository's `PROMPT.md` §9 is proven. The Rust server must keep the original behavior, use less RAM, and make DNS handling faster. Do not call the rewrite complete based on line counts, crate count, or one finished scope. Keep working until every §9 checkbox has evidence, or every remaining item is blocked or needs permission under §11.

## Repository and current checkpoint

- Worktree root: `/home/atomic/Documents/Tools/adguardrust/adguardhome-rs`
- Main branch: `rust-rewrite`. The code checkpoint is `d0df5daf`; handoff/report-only commits may be newer. Read the live HEAD and status before continuing. The handoff checkpoint itself is `4cef4f4b`; `c6ace9d0` is the preceding stop-report commit.
- Remote mirror: `mirror` → `https://github.com/ilhambintang17/adguardhomeRUST.git`. The user previously authorized pushing all commits to this mirror. Never force-push.
- No new worktrees. Reuse the existing worktrees below. Do not recreate or rewrite crates that already exist.
- All subagents were stopped at the user's request. The last active DNSCrypt fuzz was stopped deliberately; it is not a pass. Start fresh assignments after checking the current Git state.
- Current recorded proof counter is `1/447` (`file:stats.db`) from `python3 rust/tools/features.py`. That is **0.22% of feature rows proven**, not a percentage of Rust code written. Raw physical line counts from the main branch were 64,048 lines in Rust crate `src` files versus 65,718 Go production lines quoted by the user; these counts do not prove behavioral coverage.

### Latest known worktree tips

Run `git status`, `git worktree list`, and `git log --oneline -5` again before relying on this table.

| Worktree | Branch / latest commit | State at stop |
|---|---|---|
| root | `rust-rewrite` / read live HEAD first (code checkpoint `d0df5daf`) | Clean at handoff. Handoff checkpoint `4cef4f4b`; bbolt is merged at `e66b4bc5`. |
| `.worktrees/s-sys` | `s-sys` / `5b05a280` | WIP Scope12 HTTP foundation, clean after WIP commit. Crate gates are not complete. |
| `.worktrees/prep-dhcp` | `prep-dhcp` / `c36863ac` | WIP commit intentionally restores old DHCP refresh order to prepare RED; no test was run on this WIP. Restore the fixed order after proving RED. |
| `.worktrees/prep-runtime` | `prep-runtime` / `068a3630` | Scope7 test/map/HANDOFF only; no Go or Cargo test was run for the new unload test. |
| `.worktrees/s2-urlfilter` | `s2-urlfilter` / `78a58ce7` | Scope4 config map/docs; worktree clean. Historical Go baseline exists, but current Rust RED/GREEN and gates remain pending. |
| `.worktrees/s5-dnscrypt` | `s5-dnscrypt` / `d5cc21bf` | WIP test-fixture/HANDOFF commit; clean. Fresh 600-second UDP/TCP fuzz was stopped after about five minutes, exit 130, no final counters and no PASS. |
| `.worktrees/s-bbolt` | `s-bbolt` / `da33b383` | bbolt is merged in root; worktree clean. Coordinator verification is recorded in `REPORT.md`. |
| `.worktrees/s3-dnsproxy` | `s3-dnsproxy` / `b54f68e8` | DNSProxy base work; not merged, transport/integration evidence remains open. |
| `.worktrees/s1-os` | `s1-os` / `87ee56ec` | DNSForward custom-route fix reviewed; outer-router use and final tests/fuzz remain open. |
| `.worktrees/s1-json` | `s1-json` / `160f1eaf` | Scope9 querylog/stats work; see crate HANDOFFs for unverified gates/fuzz. |
| `.worktrees/prep-config` | `prep-config` / `4ca78466` | Config oracle/spec preparation. |
| `.worktrees/s1-base` | `s1-base` / `a500c4df` | Scope1 base worktree. |
| `.worktrees/harness` | `harness` / `8f492791` | Harness worktree. |

The WIP tips shown above were pushed to the `mirror` remote after the stop checkpoint. Verify the remote before making further pushes. There are also existing `s-dnsmsg` and other worktrees. Inspect all of them; do not infer their status from this abbreviated table.

## Read before acting

Read all of these completely and reconcile them against the current repository, in this order:

1. `/home/atomic/Documents/Tools/adguardrust/PROMPT-LANJUT.md`
2. `rust/HANDOFF.md`
3. `rust/MAP.md`
4. `rust/REPORT.md`
5. `PROMPT.md` (especially §§8, 9, 11, 12)
6. `rust/DECISIONS.md`, `rust/GLOSSARY.md`, `rust/AGENTS.md`, `rust/REVIEW-PLAN.md`
7. `HANDOFF.md` for every crate/worktree you will touch.

If docs and repo disagree, trust `git status`, current source and tests. This is a continuation: do not repeat Phase 0 or old tests whose exact current commit already has coordinator evidence. Re-run any claim that is only author/reviewer evidence or predates the latest source change.

## CodeGraph inventory requirement

The existing `rust/MAP.md` contains stale historical snapshots. Reconcile the full Go core inventory using CodeGraph, scope by scope, and update the current map with each Go package/file group → Rust crate/module → `ported`, `partial`, `not ported`, and `proof status`. Include excluded Go packages and why they are out of scope. Cover every scope in the prompt, including handlers and application integration. Do not infer coverage from LOC. CodeGraph's current index is main-worktree based; explicitly compare each non-main worktree via its Git branch after the CodeGraph pass.

## Multi-agent and build rules

- Keep exactly **3 subagents active**. Root is also a worker and coordinator; do not wait idle. When an agent finishes, inspect its worktree and commit, re-run the relevant checks as coordinator, obtain independent review, then refill the slot with the next open item from `REPORT.md`, `MAP.md` and crate HANDOFFs.
- Never let an author review its own change. Use a different agent for read-only review. Root must rerun every claimed PASS before recording it as proven.
- Maximum 4 concurrent Rust compilers including root; RAM is 12 GB. Prefer one heavy Cargo task at a time. Stop or serialize work if swap grows or test timeouts appear; never reduce test quality.
- Set `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2`. Start shell commands with `rtk` (see `/home/atomic/.codex/RTK.md`). Use `rust/tools/slot.sh` where the crate HANDOFF requires it.
- Use CodeGraph before exploring indexed Go/Rust code. The CodeGraph index is based on the main worktree and may not include the other worktree's newest changes; for branch-only source, use `git show <branch>:<path>` and state that limitation.
- Each code change follows `PROMPT.md` §8: Go/oracle baseline first, port test, prove RED, fix, prove GREEN, fuzz 600 s after the last parser/source change, then fmt, Clippy `-D warnings`, tests, workspace tests, and AArch64 as applicable. Do not weaken tests, edit recordings to pass, or use skip flags.
- Tests use local stubs and `127.0.0.1`; use high ports except documented DHCP namespace tests. Namespace name is `rootlesskit unshare -nm` / `unshare -Urnm` as recorded per crate. Never use `sudo`. Ask the user only for actions that truly require §11 permission, such as privileged low-port/veth/system-package work.
- Commit each module locally (`wip:` if unfinished), no attribution trailers. Keep crate HANDOFFs current. The mirror push is authorized, but do not push unverified changes or force-push.
- Clean temporary directories and ensure no process remains when stopping. If the user says stop, ask each active agent for its last state, stop its process, commit any dirty worktree as WIP, update HANDOFF/MAP/REPORT, and provide the exact resume point.

## Latest evidence and exact open items

### Scope12 `agh-home` — root WIP (`s-sys`, `5b05a280`)

- Added HTTP module wiring, `Web` with catch-all frontend route and route registration, request body limits, `aghhttp` helpers, and Go oracle `rust/oracle/home`. `HANDOFF.md` and `GO-TEST-MAP.md` in that worktree describe the state.
- Go HTTP oracle most recently passed: `rtk proxy env TMPDIR=/tmp go test -count=1 ./rust/oracle/home` (0.005 s), covering 404, 416 and handler cache override.
- A Rust 404 test passed on an earlier draft. Source changed after that run; the current 404/416/override Rust tests are **not verified**. Rerun them before claiming pass.
- Independent review found Go `serveError` clears `Cache-Control`, `Content-Encoding`, `Etag`, and `Last-Modified`; current Rust marker clears only `Cache-Control`. There is no encoded-slash Rust regression test. Hyper body-frame errors are still treated as EOF. Fix and test these gaps.
- Still not ported/wired: DoH hook; auth/rate limit; request logging; post-install/HTTPS redirect; control/auth/install/profile/status/update APIs; runtime/system traits; mobileconfig; config/application startup; signal/CLI; embedded frontend replay. Scope12 is very incomplete.

### Scope5 DNSCrypt (`s5-dnscrypt`, `d5cc21bf`)

- The IPv6 wildcard-source test input was corrected to use an FQDN. Agent reports focused regression 1/1, all-targets 33 unit + 8 oracle, workspace test exit 0 through a no-skip temporary namespace adapter, Clippy and AArch64 PASS. Coordinator has not rerun these claims.
- Package fmt passed; workspace fmt check failed only in unrelated `agh-user/tests/users.rs:222`. Do not edit another crate in this worktree.
- Fresh hostile UDP/TCP differential fuzz used seed `1879181995`, exact test `hostile::hostile_packets_same_as_go`, and was intentionally stopped after about five minutes (exit 130) at user stop. No counters/final result; **not PASS**. Run a full 600 seconds after any final source/test changes.

### Scope8 `agh-client` (`prep-dhcp`, `c36863ac`)

- WIP commit temporarily puts `leases()` before `clear_source(Source::Dhcp)` to set up the panic regression RED. No test was run on this WIP. The last committed Go-compatible source is `ae1b4875`/docs `8d7d7eeb`; it clears state before invoking the lease provider.
- Next: run exact test `storage::tests::update_dhcp_clears_stale_source_before_panicking_lease_provider` on the RED WIP, restore the correct order, prove GREEN, then coordinator-run all-targets, lint/AArch64 and a fresh 600-second fuzz after final source changes. Existing older author results are not coordinator proof.

### Scope7 filtering (`prep-runtime`, `068a3630`)

- Added `unload_clears_derived_state_only` plus map/HANDOFF; Go's `load_unload` subtest itself has no assertions, while Go `unload` resets `RulesCount` and checksum. The focused Go attempt was blocked before startup by namespace permissions. Rust test is unrun.
- Sequence 185 from historical operations fuzz is still unresolved: author mismatch output was lost; a stale async publication race is only a hypothesis. Do not make a speculative production fix. Revalidate replay pin, exact sequence replay and fresh 600-second campaigns after the current test/map changes.

### Scope4 config (`s2-urlfilter`, `78a58ce7`)

- Static audit maps schema transitions 0→1 through 34→35, including 30→31 via `v30/output`. Previous Go baseline is recorded in the crate HANDOFF; there was no current Rust run. Next use the documented historical helper snapshot for exact RED, restore the current helper for GREEN, then run package gates/fuzz and independent review.

### Remaining known scopes

- Scope2 URLFilter, Scope3 DNSProxy and encrypted transports, Scope6 DHCP namespace/veth, Scope9 querylog/stats, Scope10 DNSForward integration, and Scope13 end-to-end/soak/performance/security all remain open to differing degrees. Read each latest crate HANDOFF; don't use this list as a substitute for it.
- bbolt has been merged and coordinator-verified at `e66b4bc5`; preserve its evidence and don't redo its long fuzz without a source change or explicit reason.
- Current `features.py` is `1/447`. Keep `FEATURES.md`, `features.done`, `MAP.md`, `REPORT.md`, and crate HANDOFFs synchronized as evidence is added.

## Completion gate

Read and satisfy every applicable item in `PROMPT.md` §9: all feature rows tested; Go tests mapped; `dnsdiff` ≥1M queries across UDP/TCP/DoT/DoH/DoQ/DNSCrypt with 0 diffs; 100% app replay and strict gate; config/data round-trip compatibility; unchanged frontend Playwright E2E; DHCPv4/v6 namespace tests; one hour per parser with zero crash/difference; two-hour soak with stable RSS and correct answers; fmt/clippy/tests/deny/audit/AArch64; binary independent of Go/Node/Adguardhome files; and all performance targets across ≥5 alternating taskset runs. Preserve the targets verbatim from §9. Report blockers with the exact permission or environment rule and continue independent work while waiting.

Do not stop after one scope or one wave. Do not claim completion until all of §9 is proven.
