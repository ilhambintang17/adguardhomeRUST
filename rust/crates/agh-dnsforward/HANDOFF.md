# agh-dnsforward

Port Go `internal/dnsforward` request processing into a Rust `agh-dnsproxy::Handler`. The target pipeline has nine ordered stages: initial handling, DDR, DHCP hosts, DHCP addresses, request filtering, upstream, response filtering, ipset, and query log/statistics.

## Posisi terakhir

- Worktree `/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s1-os`, branch `s1-os`.
- Commit `f604026f wip: cover dnsforward filtering and block modes` adds six fixed Go oracle cases: client/tag rules, `/etc/hosts`, `$dnsrewrite`, filtered upstream A/AAAA addresses, and all four non-default block modes. The next local change adds `access_allowlist_cidr_v4_v6`; `cases.jsonl` and `golden.jsonl` now contain eleven cases.
- Oracle tests passed after the latest case: `ORACLE_REGEN=1 TMPDIR=$PWD/rust/target/s10-oracle-tmp GOCACHE=$PWD/rust/target/s10-oracle-cache go test -count=1 ./rust/oracle/dnsforward` — PASS, 10.249 s; the same command without `ORACLE_REGEN=1` — PASS, 10.201 s. The fixed case proves IPv4 CIDR allowlist acceptance, TCP REFUSED for a nonmember, and IPv6 UDP drop. `gofmt -d` and `git diff --check` were clean.
- `Cargo.toml` and initial behavior tests are present. Tests describe Go block-mode replies and post-upstream CNAME/A/AAAA filtering. No Rust behavior implementation or Cargo verification is claimed yet; run the tests red before implementing after the build slot is released.
- No Cargo command has been run for this crate. The current Cargo slot belongs to another agent.

## Design and integration boundary

- Keep crate-local traits/adapters for filtering, client identity, DHCP, ipset, query log, and statistics until the corresponding crates/APIs are merged. Do not edit their crates from this worktree.
- `agh-dnsproxy::Request` currently contains the DNS message, protocol, peer/local socket addresses, and custom upstream only. It does not carry the DoH/DoT `ClientID`; an adapter or a later request-context API is required to preserve exact client identity behavior.
- `agh-dnsproxy::Proxy::resolve` performs upstream resolution without invoking the application handler again. The server handler should call it at stage 6 after local/early handling and before response filtering.
- The Go oracle covers pipeline traces, access drop/REFUSED behavior, IPv4 CIDR allowlist and an IPv6 blocked peer, CNAME and answer IP filtering, DHCP A/PTR, DNS64, DDR, `RefuseAny`/NOTIMP, client IDs, tags, hosts, rewrite, block modes, query log, and stats. HTTPS/SVCB hint filtering, broader malformed-input and lifecycle branches, real listeners, and some Go tests remain open in `GO-TEST-MAP.md`.

## Bukti dan perintah berikutnya

- Go oracle: PASS, 11 fixed scripts, recorded above.
- Rust: NOT RUN. After a Cargo slot is granted, set `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2`; use `sh rust/tools/slot.sh cargo ...`. First run `cargo test -p agh-dnsforward --test behavior` and retain its expected red result, then implement without changing fixtures.
- Required later checks: `cargo fmt --all -- --check`, `cargo clippy -p agh-dnsforward --all-targets -- -D warnings`, focused and workspace tests, and `cargo check -p agh-dnsforward --target aarch64-unknown-linux-gnu`. Fuzz only when parser inputs are added and a solo slot is assigned.
- Integration, complete Go test mapping, broader fixed cases, independent review, and merge are outstanding. Do not mark Scope 10 complete until parity and gates have fresh evidence.
