# Bukti penerimaan rewrite Rust

Snapshot historis saat pengguna meminta stop pada 2026-12-27 WIB; bukti baru dari resume dicatat di bagian bawah. Bukti berasal dari branch `rust-rewrite` atau commit worktree yang disebutkan. Hasil Go lawan Go menguji harness. Bukti itu belum masuk hitungan paritas binary Rust.

## Kebenaran dan integrasi

| Syarat | Bukti saat ini |
|---|---|
| [ ] Semua baris fitur lulus | Main branch `python3 rust/tools/features.py`: **0/447**. Unmerged harness branch `f8e8d5eb` marks 3 directly evidenced rows (`app:permcheck`, `file:pidfile`, `file:stats.db`), output **3/447**; 444 remain unmarked and the branch is not integrated. |
| [ ] Padanan tes Go lengkap | Tes crate awal tersedia. Daftar padanan dan pengecualian semua scope belum lengkap. |
| [ ] ≥1 juta query, 0 beda, semua protokol | Binary Rust lengkap belum tersedia. Harness Go-Go follow-up `f8e8d5eb` checks `fastest-addr` and `aged-data` with 0 differences, transients, or lost packets on either side at 1,600 queries. It does not prove the ≥1-million Rust gate. Positive multi-candidate `fastest-addr` remains blocked because Go hardcodes probes on 80/443. |
| [ ] App replay 100%, gate, installdiff, authdiff | Hasil Rust lengkap belum tersedia. |
| [ ] Migrasi semua skema dan data dua arah | Config Go oracle `493a3191` has a 66-row map, direct current schema 0–34 full-payload comparison to stepwise migrations, and focused schema 5→6/8→9, 16 QUIC inputs, valid-untrusted TLS and all `HasIPAddrs` branches. Seven Go packages/vet pass. `TestHostsContainer_PathsToPatterns`, interface enumeration and Linux `TestHasStaticIP` remain partial/blocked at package-private seams. Bbolt has five Go-written stats units read by Rust and checked after Go reads Rust writes. Full Rust config/storage parity remains open. |
| [ ] Playwright dengan frontend asli | Belum dijalankan pada Rust. |
| [ ] DHCPv4/v6 di namespace | `prep-dhcp` `7c90edba` has Go oracle cases for v4/v6 frames/config/route, including expired lease, v6 exhaustion, Solicit→Request, malformed/zero MAC, expired v4 allocation, INIT-REBOOT and safe checker/ICMP config cases. Rapid Commit's six response options and INIT-REBOOT's four ACK options are asserted. Go package tests/vet/gofmt PASS. Rows 82, 85, 96–101, 112–113, 118 remain partial; no Rust parity or veth/namespace DHCP test exists. |
| [ ] Fuzz 1 jam per parser | Fuzz 600 detik `agh-base` lulus (21 tetap, 29.987.400 acak, 0 beda, `seed 2026122601`). `agh-urlfilter` final updated corpus PASS 600.011494471s (5,866 fixed, 3.752.928 generated, 0 beda, seed `2026122601`). `agh-bbolt` scripts fuzz lulus (567 file, 1.203.595 baris, 602,19s) dan gob fuzz lulus (14.016.855 streams, 600,30s); `agh-dnsproxy` final fuzz lulus 15.930 scripts/601,64s. DNSCrypt final post-fix fuzz PASS 600.42s/28,943,698/0 diff (seed 1879181995). `agh-os` 600s rerun and `agh-sys` 600s remain. Fuzz 1 jam per parser belum lengkap.
| [ ] Soak 2 jam | Belum dijalankan. |
| [ ] fmt, clippy, test, deny, audit dan aarch64 | Integrasi bbolt `98137bf`: fmt, clippy `-D warnings`, aarch64, workspace 197 passed/1 ignored via native adapter. After URLFilter merge `f92719c7`, integrated full workspace PASS 201 passed/1 ignored using a temporary native `unshare -Urnm` adapter, with no skip; direct RootlessKit run fails only at host uid_map setup. After DNSProxy merge `ab479c28`, full workspace PASS 212 passed/1 ignored with the same no-skip adapter; direct RootlessKit still fails only at uid_map setup. DNSCrypt worktree `7e74ea79` passed its workspace suite via the adapter; after merge `06c791a8`, integrated full workspace PASS 236 passed/1 ignored via the same no-skip adapter, while direct RootlessKit fails only at host uid_map setup. Final gate after all merges, `cargo deny` and `cargo audit` remain open. |
| [ ] Binary mandiri | Binary Rust lengkap belum tersedia. |

## Performa

Angka historis Go ada di [BASELINE.md](BASELINE.md). Perbandingan berikut membutuhkan build Rust, minimal lima putaran bergantian, dan pemisahan inti CPU dengan `taskset`.

| Ukuran | Go pada sesi pembanding | Rust pada sesi pembanding |
|---|---|---|
| p50 dan p99 semua skenario | Belum diukur | Belum diukur |
| QPS cache hit dan blokir | Belum diukur | Belum diukur |
| RSS idle | Belum diukur | Belum diukur |
| RSS sesudah 100.000 domain diblokir | Belum diukur | 17.888 KiB di crate-only release microbenchmark (sekali ukur; app end-to-end/five-round run masih terbuka) |

## Perintah yang dijalankan

```bash
# rust-rewrite b12e2b28 / ad66b47d, dari rust/
export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2
cargo test --workspace
AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-base -p agh-os -p agh-sys --test oracle --no-fail-fast -- --nocapture --test-threads=1

# harness 143119c0, dari .worktrees/harness/
go test ./rust/oracle/dnsdiff
go build -o rust/target/dnsdiff ./rust/oracle/dnsdiff
TMPDIR="$PWD/rust/target" rust/target/dnsdiff -a ../../bin/agh-go -b ../../bin/agh-go -ageddata ../../bin/ageddata -s aged-data,fastest-addr -n 1600 -seq 320 -bad 160 -par 1 -port 24400 -slack 0

# prep-config 63d3d6d6, dari .worktrees/prep-config/
TMPDIR="$PWD/rust/target" go test -v -count=1 ./rust/oracle/config ./internal/configmigrate

# prep-runtime a8d63bbf, dari .worktrees/prep-runtime/
TMPDIR="$PWD/rust/target" go test -v -count=1 ./rust/oracle/runtime

# prep-dhcp 9e36a917, dari .worktrees/prep-dhcp/
TMPDIR="$PWD/rust/target" go test -count=1 ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc
```

## Bukti tambahan setelah resume

### Gate rerun 2026-12-28 (GAGAL, jangan klaim PASS)

- `export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2; sh rust/tools/slot.sh sh rust/tools/gate.sh` keluar `101`, tanpa flag skip.
- `agh-slice::tests::same_replies_as_goslice` gagal pada `crates/agh-slice/tests/parity.rs:178`: `Command::spawn().unwrap()` menerima `ENOENT` (`No such file or directory`). Belum ada perbedaan DNS yang dicatat. Dalam test binary ini 7 lulus, 1 gagal; hitungan seluruh gate tidak tersedia.
- Parser ringkasan gate juga menemui `grep: .../rust/target/coord/test.log: binary file matches`; ini membuat ringkasan passed/failed kosong, tetapi bukan penyebab kegagalan Cargo.
- Rerun fokus `cargo test --offline --manifest-path rust/Cargo.toml -p agh-slice --test parity same_replies_as_goslice -- --exact` berjalan lebih dari 90 detik tanpa output baru dan dihentikan koordinator (`exit 130`). Tidak ada hasil PASS/FAIL tes fokus yang dapat disimpulkan. Investigasi penyebab spawn/hang masih terbuka; jangan mengubah tes atau korpus agar gate hijau.

- Branch utama `rust-rewrite` pada `d053842d`: baseline `cargo test --workspace` menjalankan mayoritas suite tetapi gagal di `agh-sys::services_same_as_go`. Error: `rootlesskit unshare -nm` gagal saat `newuidmap` menulis `uid_map` (`Operation not permitted`); proses memiliki `NoNewPrivs: 1`. Perintah langsung `rootlesskit unshare -nm true` memberi error sama. Tidak ada flag skip yang dipakai. Ulangi setelah merge; jangan menafsirkan kegagalan namespace sebagai hasil parity.
- Resume namespace alternatives (root worktree): `rtk unshare -Urnm true` lulus; `rtk unshare -Urnm ip link add adgtest0 type veth peer name adgtest1` lulus (ephemeral user+mount+network namespace, tidak ada interface di host). `rtk unshare --user --map-current-user --mount --net ip link add adgtest0 type veth peer name adgtest1` gagal `Operation not permitted`; RootlessKit nested in that namespace fails because it sees uid 0 and no subuid ranges. Ini hanya membuktikan pembuatan namespace/veth dasar, bukan DHCP or Rust app networking; tes protokol masih perlu.
- Go oracle config audit `prep-config` commit `caa086ca`: `rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-config/rust/target/oracle-config-audit-tmp go test -count=1 ./rust/oracle/config ./internal/configmigrate ./internal/configmgr ./internal/aghnet ./internal/aghtls ./internal/aghuser ./internal/home` → all 7 packages PASS (0,640s; 0,257s; 0,006s; 0,008s; 0,357s; 0,226s; 0,859s); matching `go vet` exit 0/no diagnostics. TMPDIR removed. HANDOFF lists edge tests still lacking oracle cases; no Rust parity claimed.
- Config oracle follow-up `prep-config` `493a3191`: five previously partial rows now have fixed coverage for schema 5→6 no-client/IP-only/MAC-only, schema 8→9 TLD present/absent, all 16 QUIC inputs, valid-but-untrusted certificates and all `HasIPAddrs` initial/update branches. Added local `aghnet`/hosts cases. Exact seven-package Go suite passed (oracle 1.697s; configmigrate 0.147s; configmgr 0.004s; aghnet 0.009s; aghtls 0.569s; aghuser 0.232s; home 0.960s); vet clean, gofmt and diff check clean. Remaining: hosts paths-to-patterns internal glob and interface enumeration/Linux static-IP checks need unexported/package-private seams. No Rust parity claimed.
- Go oracle runtime audit `prep-runtime` commit `4b92f01c`: `rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/oracle-runtime-audit-tmp go test -count=1 ./rust/oracle/runtime ./internal/filtering/... ./internal/client ./internal/whois ./internal/querylog ./internal/stats ./internal/dnsforward` → 11 packages PASS; matching `go vet` exit 0/no diagnostics. TMPDIR removed. HANDOFF lists unrepresented Go cases, fuzz/bench/platform exclusions; no Rust parity claimed.
- Go runtime oracle follow-up `prep-runtime` `0d76fa46`: adds five per-scope `GO-TEST-MAP.md` files covering 167 upstream Test/Fuzz names (filtering 54, client 26, querylog 20, stats 10, dnsforward 57), case corpora/assertions (filtering 9, client 4, querylog 6, stats 2, dnsforward 2) and local loopback stubs. Exact requested package suite PASS; `go vet` clean; `gofmt -l` empty. Maps/spec still explicitly leave the exact nine-stage ServeDNS trace, upstream HTTPS/SVCB hint filtering, parser fuzz campaigns and other PARTIAL/NOT_REPRESENTABLE cases open. No Rust parity claimed.
- Worktree `prep-dhcp`, `9e36a917` + follow-up `f6eac380`: Go oracle and 101-name map cover v4/v6 frame/config/route; follow-up adds expired leases, v6 exhaustion, Solicit→Request, malformed/zero MAC, expired v4 allocation, INIT-REBOOT, checker injection, and ICMP config validation. Exact three-package `go test -count=1`, matching `go vet`, `gofmt -d`, and diff check PASS; TMPDIR removed. Remaining Partial rows 82, 85, 96–101, 112–113, 118 are listed honestly; no live interface, veth, namespace, or Rust parity test was run. W1 independent review pending.
- URLFilter first-pass commit `fc88ab46`: `GO-TEST-MAP.md` covers 96 upstream Test/Fuzz names (29 urlfilter + 58 rules + 9 filterlist) with mapped/partial/not-applicable reasons. Added exact DNS inputs for empty-engine, whitelist, important, IP, agh1950, simple-rule boundary cases, DNS-visible `TestParseCTags`, and all eight `TestParseClients` spellings. Go test/vet, targeted oracle (5,848 fixed/0 diff), all-target, fmt/clippy/aarch64 PASS. First-pass fuzz PASS 600.005001062s/5,848 fixed/3,743,328 generated/0 diff. Workspace passed via temporary native namespace adapter; direct RootlessKit uid_map is blocked. Review follow-up is documented below.
- Review DNSProxy `856af40f` found no source mismatch on routes, DNS64 code, cache/pending or ID handling; P2 coverage gap was closed by `bfaa0c91` fixed SOA TTL, CNAME, excluded AAAA and PTR cases. W1 independent review of follow-up PASS: cases map to Go `dns64_test.go:274-420`; oracle compares raw reply wire plus all four upstream counters. No review test rerun; W2 raw fuzz evidence is below.
- DNSCrypt `e03c399f` introduced certificate/framing/packet/client/server and proved Go↔Rust interop over UDP/TCP for both constructions. `b05f5de6` adds 2s first-frame and 8s idle TCP deadlines and wraps host lookup/connect/exchange in configured timeout. Go audit `e8445d06` maps 27 upstream tests (19 mapped, 7 partial, 1 N/A); 56 tests/7 packages and vet PASS. Audit found post-connect retry mismatched miekg/dns `Client.ExchangeContext`. Fix `3601be01` stops fallback after a connected exchange fails and adds a local regression while preserving fallback after refused dial. On `3601be01`, all-target 22 unit + 2 oracle, 100,472 generated/0 diff, fmt/clippy/aarch64 PASS; final fuzz PASS 600.42s/28,943,698/0 diff (seed 1879181995); W1 independent review PASS. Exact final command: `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s5-dnscrypt/rust/target/dnscrypt-verify-20261226 AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=1879181995 cargo test -p agh-dnscrypt --test oracle parsers_same_as_go -- --exact --nocapture`. Evidence commit `7e74ea79` records the DNSCrypt worktree workspace run. After ordered merge `06c791a8`, integrated full workspace PASS 236 passed/1 ignored via temporary adapter to `/usr/bin/unshare -Urnm --`, with no skip; direct no-skip run fails only at RootlessKit uid_map. Adapter/temp files removed.
- Source worktree `s-bbolt`, commit `290a7cd1` + fix `c837be3`, merged into `rust-rewrite` at `98137bf`: gob fuzz PASS 600,30s/14.016.855/0 beda; fix mempertahankan direct-open file `AGH_STATS_DB` sekaligus empat repage. Targeted `real_stats_db` PASS (5 unit fixture asli + 5 per page-size 4096/8192/16384/65536; 0,27s); oracle package compile-only (`no test files`). W2 re-review PASS; workspace/fmt/clippy/aarch64 and 68 Go tests were reported passing on source commit. `cargo test --workspace` on integrated `rust-rewrite` is pending because W2 raw DNSProxy fuzz is active.
- URLFilter branch `s2-urlfilter` commit `0629ceb4`, merged as `f92719c7`: 96-row Go map with exact DNS cases, GitHub boundary, 8 ParseClients spellings, DNS-visible ParseCTags, 16 direct badfilter pairs and two quoted-empty client inputs. Fixed oracle PASS 5,866/0; final fuzz PASS 600.011494471s/3,752,928/0 diff (seed 2026122601); Go test/vet, all-target, fmt/clippy/aarch64 and source review PASS. Integrated workspace PASS 201 passed/1 ignored via native adapter with no skip; direct RootlessKit uid_map fails. Solo crate-only release measurement command: `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/urlfilter-memory-100k cargo run --release --manifest-path /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/Cargo.toml -p agh-urlfilter --example measure -- 100000`. Output: baseline 2,720 KiB, indexed 17,824 KiB, warmed 17,888 KiB, 155.32 bytes/rule, cold 330.1 ns, hit 334.8 ns, miss 336.1 ns. Read-only source review found no matcher/order/badfilter/rewrite/regex mismatch. Full application performance benchmark remains open.
- Worktree `s3-dnsproxy`, commit `6f16077d`: `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-dnsproxy --test oracle -- --nocapture` lulus 601,66s, 15.865 scripts, 0 differences (seed `2026122601`, random phase 600s). Repro pendek 10s lulus 277 scripts/0 beda setelah perbaikan UDP/TCP ephemeral pair race dan barrier semua query mode parallel. Tes 10 behaviour + 92 oracle scripts dilaporkan lulus. Gate dan review independen belum selesai; belum merge.
- DNSproxy earlier commit `856af40f` fixed the parallel upstream counter snapshot; isolated oracle (92 scripts/0 diff), fmt, clippy, all-target and aarch64 passed. Latest follow-up `bfaa0c91` closes DNS64 cases and has W1 review PASS; latest fuzz evidence and the RootlessKit restriction are recorded above. Workspace suite remains to be rerun after merge.
- Harness `harness` `143119c0` + `f8e8d5eb`: `dnsdiff -s aged-data,fastest-addr -n 1600 -seq 320 -bad 160 -par 1 -port 24400 -slack 0` Go-Go results: both scenarios 0 diffs, 0 transients, 0 losses on either side. `go test -count=1 ./rust/oracle/dnsdiff ./rust/oracle/ageddata`, matching vet and `gofmt -d` pass; these Go packages have no test functions. The branch marks 3 direct feature rows, but has no `dnsdiff` source edit. Positive multi-candidate remains BLOCKED by Go's hardcoded TCP probes on ports 80/443, which cannot be used under the high-port-only test rule.

## Keputusan terbuka

- `fastest-addr` pada harness memilih satu kandidat yang bisa digunakan dari dua respons upstream. Tes upstream Go pada port dinamis tinggi lulus, tetapi aplikasi Go meng-hardcode ping TCP pada 80/443. Probe integrasi positif multi-kandidat tetap BLOCKED oleh larangan port <1024; jangan ubah implementasi Go atau tes agar tampak lulus.
- Kesetaraan cipher CBC dari `override_tls_ciphers` menunggu keputusan ADR-018.
- Perubahan pembuatan skrip layanan untuk menangani argumen shell menunggu keputusan pengguna.

## Snapshot yang belum tergabung

| Worktree | Commit lokal | Pekerjaan utama yang masih tertunda |
|---|---|---|
| `s-bbolt` | `290a7cd1` + `c837be3` → merge `98137bf` | Fix P2 + targeted `real_stats_db` PASS; W2 independent re-review PASS; integrated fmt/clippy/aarch64 and workspace PASS via native namespace adapter. |
| `s2-urlfilter` | `36f6c944` + `1e65f144` + `141ef665` + `03b80c71` + `fc88ab46` + `0629ceb4` → merge `f92719c7` | 96-row Go audit; exact cases; Go/Rust gates, review and 600s fuzz PASS; integrated workspace PASS 201/1 via native adapter. Per-rule memory PASS; full application benchmark pending. |
| `s3-dnsproxy` | `856af40f` + `bfaa0c91` → merge `ab479c28` | DNS64 P2 cases, 15,930-script 600s fuzz, fmt/clippy/aarch64 and W1 review PASS; integrated workspace 212/1 via no-skip native adapter. Solo benchmark pending. |
| `s5-dnscrypt` | `e03c399f` + `b05f5de6` + `e8445d06` + `3601be01` + `7e74ea79` → merge `06c791a8` | Go map, all-target/fmt/clippy/aarch64, final 600s parser fuzz, W1 review, and integrated workspace 236/1 via no-skip native adapter PASS. Cargo.lock reconciled in merge; direct RootlessKit uid_map remains host-blocked. |
| `prep-config` | `63d3d6d6` + `caa086ca` + `464e54d0` + `f659f3fe` + `493a3191` | 66-row map; schema 0–34 payload comparison; migration/QUIC/TLS/IP focused cases; seven Go packages + vet PASS. Three documented package-private/API gaps remain. Rust parity not implemented. |
| `prep-runtime` | `a8d63bbf` + `4b92f01c` + `0d76fa46` + `3e1f09c3` | Five maps/167 Go test names; focused cases and local stubs added; Go suite/vet/gofmt PASS. Timeout and skipped-race map claims clarified. Stage trace, HTTPS/SVCB hint, parser fuzz and explicit partial rows remain; independent post-fix review and Rust parity are open. |
| `prep-dhcp` | `9e36a917` + `f6eac380` + `7c90edba` | Go oracle lease/pool/request/MAC/INIT-REBOOT cases, safe checker/ICMP validation and 101-name map; response-option assertions now cover Rapid Commit and INIT-REBOOT; tests/vet/gofmt PASS. Partial rows 82, 85, 96–101, 112–113, 118 remain; independent post-fix review, Rust parity and DHCP veth protocol tests are open. |
| `harness` | `143119c0` + `f8e8d5eb` | Go-Go `fastest-addr`/`aged-data` 0 diff/transient/loss; 3/447 directly evidenced feature rows. No `dnsdiff` code change; positive multi-candidate remains BLOCKED by 80/443 port restriction. Merge pending. |

## Integrasi terbaru setelah merge bbolt

- `rust-rewrite` merge commit `98137bf` added `agh-bbolt`. Root `rust/` fmt check passed: `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk cargo fmt --all -- --check`. Clippy passed: `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk cargo clippy --workspace --all-targets -- -D warnings`. Aarch64 passed: `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk cargo check --workspace --target aarch64-unknown-linux-gnu` (4.23s, 11 crates compiled).
- Plain workspace test command `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR="$PWD/target/bbolt-integration-tmp" rtk cargo test --workspace` reached all crates and failed only at `agh-sys::services_same_as_go`: host RootlessKit could not write uid_map (`newuidmap ... Operation not permitted`). No skip flag was set.
- The same test suite passed without skipping namespace coverage using a temporary PATH adapter. Adapter content:

```sh
#!/bin/sh
if [ "$#" -lt 3 ] || [ "$1" != "unshare" ] || [ "$2" != "-nm" ]; then
    echo "native namespace adapter: expected rootlesskit unshare -nm COMMAND" >&2
    exit 125
fi
shift 2
exec unshare -Urnm "$@"
```

  With the adapter at `target/native-rootlesskit/rootlesskit`, command `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR="$PWD/target/bbolt-integration-tmp" PATH="$PWD/target/native-rootlesskit:$PATH" rtk cargo test --workspace` passed: 197 passed, 1 ignored, 27 suites, 62.05s. No `AGH_SKIP_NAMESPACE_TESTS` was set. Adapter and temp directory were removed after the run. This used an ephemeral native user, mount, and network namespace; it did not create host interfaces.
- DNSProxy P2 follow-up commit `bfaa0c91`: from `.worktrees/s3-dnsproxy/rust`, exact raw fuzz command `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s3-dnsproxy/rust/target/dnsproxy-p2-tmp AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 rtk proxy cargo test -p agh-dnsproxy --test oracle -- --nocapture` → PASS 601.64s, 15,930 scripts, 0 differences. W1 independent review is pending.
- DNSCrypt source commit `e03c399f` passed parser fuzz 600.40s/29,148,428 generated/0 differences (seed `1879181995`) before review changes. `b05f5de6` passed 21 unit + 2 oracle/98,476/0 plus fmt/clippy/aarch64. Go audit `e8445d06` passed 56 tests/7 packages + vet, maps 27 upstream tests (19 mapped/7 partial/1 N-A) and confirms post-connect exchange errors must not retry other addresses. Fix `3601be01` adds the local regression; on this latest commit all-target, fmt/clippy/aarch64 PASS, final parser fuzz is running, and W1 read-only re-review is in progress.
- Fresh integrated baseline at root `dd9f4b08`: direct `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 cargo test --workspace` failed only at `agh-sys::services_same_as_go` because RootlessKit could not write `uid_map` (`Operation not permitted`). Re-running the identical workspace suite with a temporary PATH adapter mapping `rootlesskit unshare -nm COMMAND` to native `unshare -Urnm COMMAND` passed **236 passed, 1 ignored**, without `AGH_SKIP_NAMESPACE_TESTS` or another skip. Adapter and temp directories were removed. `rtk proxy python3 rust/tools/features.py` remains **0/447**. This is an integration baseline only; it does not prove any unimplemented scope.
- Latest Go-only prep commits: DHCP `prep-dhcp` `7c90edba` closes the exact Rapid Commit and INIT-REBOOT response-option assertion findings; final independent re-review after that commit is not recorded. Runtime `prep-runtime` `3e1f09c3` corrects map status for deterministic `TestServer_timeout` and skipped `TestServerRace`; its HANDOFF records Go package test/vet/gofmt PASS. Runtime exact nine-stage trace, HTTPS/SVCB hint behavior and parser fuzz remain open. No Rust parity is claimed for either branch.

Urutan pekerjaan berikutnya: `../../PROMPT-LANJUT.md`.

## 2026-12-27: merge `harness`

- `harness` `f8e8d5eb` digabung ke `rust-rewrite`; review oleh koordinator (bukan penulisnya).
- `bin/dnsdiff -a bin/agh-go -b bin/agh-go -ageddata bin/ageddata -s aged-data,fastest-addr -n 1600 -seq 320 -bad 160 -par 1 -port 24400 -slack 0` → 0 beda, 0 transient, 0 loss (Go lawan Go).
- `cargo test --workspace` dengan adapter `unshare -Urnm`: 236 lulus, 0 gagal, 1 ignored, 38 suite, tanpa skip.
- Tiga tanda `features.done` dari branch itu dicabut: buktinya tes crate, belum ada binary aplikasi Rust yang menjalankan fitur tersebut. `features.py` 0/447.
- Review `prep-config` dan `prep-runtime`: ISSUES (celah oracle yang meloloskan port salah). Belum digabung; perbaikan config berjalan.

## 2026-12-27: merge `prep-config`

- `prep-config` `6b20ba85` (perbaikan temuan review: subkasus migrasi, dump hosts utuh, jam sesi, golden config home, TLS server_name/mismatch) digabung di `d37100a8`.
- Sebelum merge: `go test -count=1 ./rust/oracle/config ./internal/configmigrate` dan `go vet` lulus (diverifikasi koordinator).
- Sesudah merge: `sh rust/target/coord/gate.sh` → 236 lulus, 0 gagal, 1 ignored, 38 suite.
- Tetap terbuka (tak terjangkau API ekspor): enumerasi interface, `HasStaticIP` Linux, `configFilePath`, glob `pathsToPatterns`, state map parsial setelah migrasi gagal. Belum ada parity Rust.

## 2026-12-27: merge `prep-runtime` dan `prep-dhcp`

- `prep-runtime` `2f4ffb5c` (golden per scope + `normalize.go`, urutan sembilan tahap dari log, rotasi statistik deterministik). Koordinator: tes oracle runtime/filtering/client/querylog/stats/dnsforward lulus, lalu merge; gate 236 lulus, 1 ignored.
- `prep-dhcp` `a7ae778d`. Temuan penting: aplikasi Go hanya menjalankan `dhcpd` lama (`dhcpsvc.New` tak punya pemanggil non-tes), jadi port Rust harus meniru `dhcpd`. Oracle legacy memakai `go test -overlay`. Koordinator: tes oracle/dhcpd/dhcpsvc lulus, lalu merge; gate 236 lulus, 1 ignored.
- Perilaku Go yang dipertahankan apa adanya di port: DECLINE membalas ACK lease baru dan `leases.json` basi; lease statis di luar rentang memblokir RangeStart; pool penuh NAK; RELEASE tak dikenal ACK.
- Perbaikan runtime dan DHCP belum direview ulang oleh agen independen; review dilakukan bersama review port Rust scope terkait.
- Terbuka: DoQ/TLS/QUIC asli di oracle dnsforward, mode allowlist, hint HTTPS/SVCB, jadwal sebagian hari, ipset, probe ICMP, sebagian baris legacy DHCP, belum ada parity Rust.

## 2026-12-27: fuzz ulang agh-os dan agh-sys

`AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-os -p agh-sys --test oracle` di `0b6aad94` (adapter namespace, tanpa skip): `agh-os` 45 kasus tetap + 1.814.400 acak, 0 beda, 609,49 s; `agh-sys` 4 tetap + 602.262 acak, 0 beda, 600,46 s. Syarat fuzz 1 jam per parser masih terbuka.

## 2026-12-27: M1 putaran pertama, GAGAL (1 ukuran)

`taskset -c 6-11 python3 rust/bench/bench.py go=… goslice=… rust=… --lists both --rounds 5`, server dipin `taskset -c 0-5` lewat skrip pembungkus, di `e22feda9`. Hasil mentah: `rust/bench/results/m1-e22feda9.{md,json}`.
Rust menang di QPS, p50, p99, CPU/query dan RSS kecuali `real dot block c=32` p50: rust 149 µs (per putaran 147–150), goslice 137 µs (137–141). Di skenario itu QPS 191k lawan 83k, p99 426 lawan 2.232 µs. M1 belum lulus.
Temuan: `goslice` dan `agh-slice` tidak menjawab aturan gaya hosts; `agh-go` menjawabnya. Skenario "block" daftar nyata pada kedua irisan jadi meneruskan query.

## 2026-12-27: M1 LULUS

Perbaikan `39b9c25f`: `goslice` dan `agh-slice` menjawab aturan hosts dan blokir aturan jaringan seperti `agh-go` (SOA, salinan OPT, kompresi, HTTPS). Sesudah merge: gate 249 lulus, 1 ignored; fmt dan clippy bersih.
Benchmark ulang penuh di `642c7b30`, perintah sama seperti putaran pertama, 5 putaran, median: `rust/bench/results/m1-642c7b30.{md,json}`. Rust lebih baik daripada `agh-go` dan `goslice` pada QPS, p50, p99, CPU/query di semua 24 skenario×daftar, dan pada RSS idle/sesudah blokir/sesudah beban: 0 kegagalan.
Batasan: irisan tipis tanpa querylog, statistik, dan HTTP API, jadi angka ini bukan gate performa akhir. Belum ada di kedua irisan: refuse_any, filter balasan upstream, $dnsrewrite, /etc/hosts, DDR, canary, user_rules, mode blokir selain default.

Review independen `39b9c25f`: tanpa P1, tak ada jalan pintas sepihak antara `goslice` dan `agh-slice`. Irisan belum meniru `agh-go` pada: `$client` (tanpa IP/tag klien), filter balasan upstream (CNAME dan IP), `$dnsrewrite`, `ANY` (NOTIMP), canary `use-application-dns.net`, `healthcheck.adguardhome.test`. Karena tidak memfilter balasan dan tanpa querylog/statistik, kemenangan M1 lawan `agh-go` pada query yang diteruskan sebagian berasal dari kerja yang lebih sedikit. Kasus-kasus itu wajib jadi uji Scope 10, dan gate performa diukur ulang pada binary lengkap.

## Resume 2026-12-27: status worktree aktif

- Koordinator memulai `agh-dhcp` di worktree yang sudah ada `.worktrees/prep-dhcp`. WIP commit `a0b6f720`, `be46fa46`, `470cc848`, `4ea4eb2d` menambah `LeaseDb` dengan baca/tulis silang lewat oracle `legacy_db`, skip baris invalid MAC/expiry, penulisan atomik, omission lease dinamis tanpa expiry, serta validasi DHCPv4 legacy. `cargo test -p agh-dhcp`: 4 lulus; `cargo clippy -p agh-dhcp --all-targets -- -D warnings`: lulus. Belum ada handler DHCPv4/v6, HTTP, Rust frame parity, fuzz 600 detik, veth, security review, AArch64, atau workspace gate. Commit belum di-merge.
- A1 di `.worktrees/s2-urlfilter` aktif memperbaiki `agh-config`. Laporan agen: kasus BOM pada offset 507/508/509 dan field YAML `!!binary` sudah punya tes; fuzz tak tersupresi 10 detik 7.969 kasus/0 beda. Fuzz wajib 600 detik sedang berjalan; tidak ada hasil final atau review yang diklaim.
- A2 di `.worktrees/s5-dnscrypt` aktif pada `agh-net`/`agh-user`. Laporan agen: regression awal diperbaiki, X.509 email/URI/policy/SPKI ditambahkan, tes crate lulus; suite `agh-net` masih punya satu kasus bind loopback terblokir sandbox. Fuzz TLS 600 detik aktif; empat kampanye lain, review, dan gate akhir belum selesai.
- A3 di `.worktrees/s3-dnsproxy` aktif mengerjakan DoH3/DoQ/DNSCrypt. Cargo fetch berhasil sesudah jaringan crates.io diizinkan; perubahan transport masih perlu kompilasi, tes diferensial, review, dan gate. Koordinator memegang `Cargo.lock`.
- Runtime tool saat ini menyediakan 4 slot total termasuk koordinator; tiga slot subagent sedang dipakai. Batas jumlah agen bersamaan ini tidak mengubah syarat akhir proyek atau mengurangi scope.

## 2026-12-27: gelombang aktif setelah resume

- Scope 7 in `.worktrees/prep-runtime`, WIP commit `2562188d`: package test PASS (16 unit, 3 integration); live-Go regressions include rewrite ordering/chains/trailing-dot, custom Safe Search IPList, hashchecker parent/public-suffix cases, and `/etc/hosts` aliases. The 10s smoke PASS (4,762/0); final 600s fuzz PASS (260,364/0, seed `2026122601`, 600.01s). fmt, clippy `-D warnings`, package test and crate aarch64 check PASS. Scope 7 remains partial: hashprefix/cache, service catalog, Safe Search update/cache, full Go-test map, workspace gate and latest independent review are open.
- Scope 4 `agh-config`: WIP commit `cc47c3b`; `!!binary` string behavior was corrected to match Go YAML v4 and malformed UTF-8 targeted coverage passes; fmt and workspace clippy pass. Workspace oracle still has 40 operation-level fixed-case differences and 12 random-document differences. Differential error precedence remains unresolved in `.worktrees/s2-urlfilter`; no 600-second fuzz campaign is claimed and the crate is not merged.
- Scope 4 `agh-net`/`agh-user`: commits `b7c9ea7f`, `093f7a42`, `76466e2e` remain unmerged in a clean `.worktrees/s5-dnscrypt`; a reviewed `dns_within` concern was a false positive. Full scope gate/review still open.
- Scope 5 DNS transport: WIP commit `ab35c546` in `.worktrees/s3-dnsproxy`; crate tests 31/31, fmt check and workspace clippy PASS; post-change 600-second differential fuzz seed `2026122606` PASS (15,288 scripts, 0 differences, 601.67s). Workspace suite reaches `agh-sys::services_same_as_go` then fails at rootlesskit UID/GID map setup (`Operation not permitted`); aarch64 check remains blocked by missing `aarch64-linux-gnu-gcc`. Follow-up work covers deterministic DoH race winner, custom bootstrap resolver parity and broader invalid-address error parity. No final gate or merge is claimed.
- Scope 6 DHCP: Go oracle/legacy suite command `go test ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` PASS (706 tests, 3 packages). Rust WIP commit `835dee7` in `.worktrees/prep-dhcp` after merge `379b7d45`; lease storage, DHCPv4 config validation, DISCOVER allocation/padding and lease tests pass (7 Rust crate tests). REQUEST/ACK/NAK, release/decline, v6, HTTP, final fuzz and gates remain open. Namespace preflight `rootlesskit unshare -nm true` fails before test setup with `Operation not permitted`.
- All project completion checkboxes above remain unproven. No app binary, full replay/dnsdiff, final performance run, Playwright run, soak, cargo deny/audit, or final merged gate is claimed.

## Checkpoint lanjutan agen (belum diverifikasi koordinator)

- Scope 2, worktree `s2-urlfilter`, commit `014f965c`: agen melaporkan fmt, `cargo test -p agh-urlfilter --all-targets` (5.866 kasus tetap, 0 beda), clippy `-D warnings`, dan aarch64 PASS. Fuzz 600 detik yang ada mendahului hanya perubahan example/HANDOFF; sumber crate tidak berubah menurut agen. Lima putaran solo pada corpus 100 ribu domain melaporkan median Rust 158,02 B/rule dan 18.112 KiB RSS warmed; Go 6.875,83 B/rule dan 679.476 KiB. Angka ini belum diverifikasi ulang koordinator, crate belum direview/merge, dan tidak menggantikan benchmark binary lengkap.
- Scope 6 DHCP, worktree `prep-dhcp`, commits `7f03b0e1`, `dab88aa`, `979e167`: Go oracle PASS dilaporkan untuk hostname, DHCPv6 Confirm, dan RELEASE→rediscover. Rust suite terdahulu dilaporkan 3 unit + 37 integration, fmt, clippy `-D warnings`, aarch64 PASS. Tes expired Confirm baru mengungkap mismatch wire: Go lifetime `2^32−86400` detik, Rust nol; agen sedang memeriksa aturan Go sebelum fix. Fuzz 600 detik, namespace/veth, dan port lengkap tetap terbuka.
- Scope 9, worktree `s1-json`, commits sampai `2051f8d`: agen melaporkan Go querylog/stats tests dan focused Rust (`agh-querylog` 14, `agh-stats` 10, doc tests) PASS. Go test baru menambah `older_than` between-row; Rust regression belum dikompilasi. HTTP response model/Go-test map masih partial; hasil belum diverifikasi koordinator dan `Cargo.lock` dirty untuk rekonsiliasi.
- Scope 5, worktree `s3-dnsproxy`, commits `673c0a1` dan `ab55a327`: agen melaporkan RED→PASS untuk ALPN DoQ empat token dan empat malformed `sdns://` inputs; focused tests, fmt, clippy PASS. Test-first lazy constructor baru belum dijalankan. Full crate test terhalang QUIC socket bind, RootlessKit namespace gagal `fork/exec ... operation not permitted`, aarch64 gagal karena `aarch64-linux-gnu-gcc` tidak ada. Reuse koneksi QUIC, fuzz 600s, full workspace/review tetap terbuka; `Cargo.lock` dirty sebelumnya tidak disentuh.

## Resume 2026-12-28: bukti terbaru, semua syarat proyek tetap terbuka

- Gate workspace koordinator tanpa skip: exit 101. Ringkasan log setelah memperbaiki parser: 334 lulus, 8 gagal, 1 ignored, 34 suite. `agh-dnscrypt --lib` gagal 7 tes bind loopback di sandbox (`Operation not permitted`); `agh-slice::same_replies_as_goslice` gagal saat `Command::spawn` menerima ENOENT. Tidak ada beda DNS yang tercatat pada tes itu; penyebab executable yang hilang belum diketahui. `gate.sh` kini memakai `grep -aE` untuk mempertahankan ringkasan pada log dengan NUL. Tidak ada perubahan test/assertion.
- Scope 6 DHCP WIP `7def40ad`: koordinator reran suite in rootless namespace before adding the current v6 regression (unit 7, database 42, service 12, docs 0); all passed. Exact empty DHCPv4 option 82 regression has RED→GREEN. Post-fix fuzz then failed at 170.75 s on DHCPv6 batch `2026160951..2026161000`, case 2, step 18. `duplicate_v6_option_request_lists_are_merged_like_go` contains the exact 81-byte request but was not run. No valid 600 s post-final-change fuzz PASS exists, so the §9 fuzz checkbox remains open. The veth DHCPv4/v6 test also remains open.
- Scope 5 DNSCrypt WIP docs `01f4c6a2`: coordinator's 625.07 s hostile run found zero differences in TCP/time-loop cases (219,984 server packets, 27,498 client cases, 6,571 accepted). UDP received only 40 fixed probes per construction, so timed UDP differential fuzz is still open. Six Go test-map rows remain partial; new Go/Rust baselines were not run. The crate/workspace gates are not proven by that hostile test.
- Scope 7 filtering WIP docs `508b9f06` after source commit `3226fe41`, and Scope 10 DNSForward WIP docs `8a0976cd` after test-only `749d2286`, remain in separate worktrees. Agents reported package/fuzz/lint PASS, but coordinator reruns are pending. Scope 10's trailing-slash DoH ClientID tests were added but not executed; review also found stale maps. Workspace UID map and aarch64 toolchain blockers remain.
- Scope 3b bbolt WIP `b07a4744` adds a sparse overflow oracle and constrained child test. No Go/Rust test ran and no production fix exists yet; the unbounded full-span allocation risk remains open.
- Stop checkpoint: all agents were interrupted, `ps` showed no Cargo/rustc/Go/fuzz process, and their dirty worktrees were saved with WIP commits. No scope in this section is marked PASS from agent claims alone; every §9 checkbox remains open until its full evidence is rerun and recorded.
- Tidak ada kotak §9 yang dicentang oleh bukti di bagian ini. Tes veth DHCP, ≥1 juta `dnsdiff` untuk semua protokol, app replay/install/auth/network diffs, migrasi data/config dua arah, Playwright, fuzz satu jam per parser, soak dua jam, cargo deny/audit, aarch64 penuh, standalone binary, dan benchmark final tetap belum terbukti.

## Checkpoint takeover 2026-12-27 (bukti baru, scope tetap parsial)

- Tiga subagent aktif: A2 DHCP, A3 transport, A4 filtering. Semua worktree bersih saat takeover; `prep-dhcp` kini punya perubahan test-only tak dikomit. Perintah ini belum membuktikan syarat akhir §9.
- Scope 4 config: koordinator merge `rust-rewrite` ke `.worktrees/s2-urlfilter` pada `bdd7410`, menyatukan konflik Cargo.lock/KNOWN_BUGS/oracle. `rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR="$PWD/rust/target/coord-config-verify-tmp" GOCACHE="$PWD/rust/target/coord-config-verify-cache" sh rust/tools/slot.sh cargo test --manifest-path rust/Cargo.toml -p agh-config` PASS (4 load + 8 oracle; 0 gagal); `cargo metadata --locked --offline` juga PASS. Cache/tmp dibersihkan. Open fixture `fuzz-600s-port3-0.yaml`, 2 fuzz seeds, current clippy/aarch64, independent review, dan merge ke main belum terbukti.
- Scope 6 DHCP: `prep-dhcp` `HEAD 96361fbf`; Go oracle PASS 11,75 s dan opsi/hostname tests PASS menurut agen. Fuzz mencoba 600 s tetapi berhenti pada 53,14 s dan menemukan beda nyata pada raw Ethernet DHCPDISCOVER (`02:00:00:00:00:02`); itu bukan PASS. Satu config-request error masih terhalang perbedaan route lookup host dan namespace/Docker belum tersedia. Fix + test-first sedang berjalan.
- Scope 5 transport: live `s3-dnsproxy` `HEAD 8ee71dd1` memakai `LazyEndpoint` dan memiliki tes constructor socketless; HANDOFF lama yang menyatakan eager binding stale. `plain_proxy_go` pernah gagal 1× lalu lulus 3×, sebab belum diketahui. Go-test map masih kehilangan bootstrap timeout, DoT race/pool/deadline/bootstrap/invalid bootstrap, dan QUIC truncated request. Fuzz 600 s/review/current gates masih perlu dibuktikan ulang.
- Scope 7 filtering: `prep-runtime` sinkron di `14582d68`; A4 membaca review findings. RSS kemungkinan memerlukan API/storage change pada `agh-urlfilter` di luar crate scope. `set_url` cancellation/refresh race dan stale engine overwrite perlu tes/fix; adapter `agh-dnsforward` merupakan integrasi scope 10. Tidak ada klaim gate atau RAM PASS dari checkpoint baru ini.
- Scope 9 masih partial di `s1-json` HEAD `96fa4da9`; Rust `older_than` between-row test, full HTTP fields, map Go lengkap, review, fuzz, workspace, dan aarch64 masih open.

## Resume koordinator 2026-12-28: gate pertama setelah checkpoint stop

- Pada root `rust-rewrite` `5d35b744`, worktree utama dan semua worktree terdaftar bersih; tidak ada proses Cargo/Rust/Go/fuzz saat mulai.
- Perintah gate tanpa flag pelonggar: `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh sh rust/tools/gate.sh`. Hasil dalam sandbox standar: exit 101; 156 lulus, 7 gagal, 1 ignored, 16 suite.
- Ketujuh kegagalan ada di `agh-dnscrypt --lib` dan berasal dari bind socket yang ditolak `Operation not permitted` (tes TCP/UDP lokal dan klien TCP). Log ada di `rust/target/coord/test.log`. Ini bukan bukti mismatch protokol; gate tetap GAGAL dan belum PASS.
- `rtk proxy unshare -Urnm true` gagal di sandbox standar dengan `Operation not permitted`. Preflight yang sama dengan akses namespace terisolasi yang disetujui keluar 0. Gate harus dijalankan ulang setelah pekerjaan aktif selesai, dalam namespace yang diizinkan dan tanpa skip.
- Tepat tiga subagent aktif untuk DHCP, bbolt, dan DNSCrypt sesuai instruksi pengguna terbaru. Mereka bekerja di worktree masing-masing; hasil menunggu verifikasi koordinator dan review independen.

## Resume koordinator 2026-12-28: verifikasi modul setelah gelombang awal

- Root `rust-rewrite` berada di `b1815a1b`. Tidak ada scope hasil gelombang ini yang sudah digabung.
- DHCP: worktree `.worktrees/prep-dhcp` di `eb4f72fe`, lalu commit dokumentasi blocker `c8e0ed28` menurut agen. Koordinator menjalankan ulang `duplicate_v6_option_request_lists_are_merged_like_go` di namespace terisolasi: PASS 1/1. Fuzz 600 detik di HANDOFF adalah hasil agen dan belum dijalankan ulang koordinator. Uji veth DHCPv4/v6 memakai UDP 67/547 dan tetap BLOCKED sampai ada izin §11; skrip tidak dijalankan.
- bbolt: koordinator menjalankan ulang `cargo test -p agh-bbolt --all-targets`: PASS 9 unit, 15 DB, 4 gob, 1 ignored; DB differential 2.821 baris dan gob 71.073 stream, 0 beda. Regresi sparse overflow terbatas memori dan tes page 17 MiB lulus. Fuzz 600 detik dan review independen masih terbuka.
- DNSCrypt: penulis menambahkan random UDP pada loop differential dan kasus baseline Go untuk konteks error, stamp, dan crypto. Reviewer read-only menemukan P1 pada integrasi `agh-dnsproxy`: wrapper menggandakan konteks `fetching cert:` dan `exchanging: decrypting response:`. Tes helper RED→GREEN sedang dikerjakan di `.worktrees/s3-dnsproxy`; jalur lintas-crate penuh dites setelah merge DNSCrypt. Campaign UDP+TCP 600 detik sedang berjalan di `.worktrees/s5-dnscrypt`; belum ada hasil final.
- Filtering: agen melanjutkan Scope 7 dari worktree bersih `.worktrees/prep-runtime` di `508b9f06`; verifikasi live-Go dan kesenjangan terakhir sedang ditinjau.
- Gate workspace §9 tetap GAGAL berdasarkan bukti terakhir: 156 lulus, 7 gagal, 1 ignored; tujuh kegagalan socket DNSCrypt di sandbox standar. Gate tanpa skip perlu diulang lewat namespace yang diizinkan setelah kampanye berat selesai. Semua syarat akhir §9 tetap terbuka.

## Verifikasi lanjutan koordinator 2026-12-28

- DNSCrypt timed differential dijalankan ulang koordinator pada source final `d63fc2c9` dalam namespace loopback terisolasi: PASS 619,42 s; 26.128 paket server TCP, 3.266 probe UDP (678 balasan; XSalsa/XChaCha 1.633 tiap konstruksi), 3.266 kasus client (742 diterima), 0 beda.
- `cargo test -p agh-dnscrypt --all-targets -- --nocapture` dijalankan ulang koordinator di namespace terisolasi: PASS 32 unit + 6 oracle. Parser menghasilkan 96.730 kasus, 0 beda; short hostile loop 96 paket TCP + 12 UDP probe + 12 kasus client, 0 beda.
- Koordinator menjalankan ulang `cargo fmt -p agh-dnscrypt -- --check`, clippy `--all-targets -- -D warnings`, dan check AArch64: semua PASS. DNSCrypt masih belum digabung karena dua review finding integrasi: wrapper konteks di `agh-dnsproxy` dan alokasi leaf offset jauh di bbolt sedang diperbaiki.
- Review read-only independen: Scope 7 commit `9b50959e` PASS; Scope 2 `014f965c`/HEAD `5eab5657` PASS; DHCP `eb4f72fe` + blocker docs `c8e0ed28` PASS. Review tidak menjalankan Cargo/fuzz/benchmark; klaim handoff tetap perlu bukti koordinator.
- Finding P1 bbolt: `page::required_len` lalu `read_node` membentuk Vec sepanjang offset data tertinggi; leaf Go-valid dengan key kecil jauh dalam sparse overflow span dapat memicu alokasi ratusan MiB. Sparse regression saat ini hanya menguji leaf kosong. Penulis menambah oracle Go dan tes bounded child non-kosong.
- Tiga agen aktif sekarang: penulis bbolt P1 di `.worktrees/s-bbolt`, penulis wrapper error DNSProxy di `.worktrees/s3-dnsproxy`, dan reviewer Scope 10 read-only di branch `s1-os`. Hasil fuzz 600 s bbolt dan DHCP, review independen bbolt fix, DNSProxy fix/integrasi, serta gate workspace penuh masih terbuka.

## Update lanjutan koordinator 2026-12-28: bbolt dan DNSForward

- bbolt P1 fix commit `8a04fb33` membuat pembacaan key/value per descriptor tanpa membentuk Vec untuk gap. Koordinator mengulang all-targets: 9 unit, 16 DB, 4 gob PASS; 1 ignored, 0 gagal. Tes leaf far-offset non-empty, overflow kosong, dan page 17 MiB lulus; DB differential 3 file/2.821 baris/0 beda; gob 72.832 streams/0 beda. `fmt`, clippy `-D warnings`, dan AArch64 juga PASS saat diulang koordinator.
- Campaign bbolt 600 s pada `8a04fb33` sempat dimulai tetapi koordinator menghentikannya dengan exit 130 setelah reviewer menemukan P2 source-validity. Itu bukan PASS dan perlu dijalankan ulang sesudah final fix.
- Bbolt P2: parser menghitung total byte key/value dan menolak jika jumlah total melebihi logical span, meskipun tiap descriptor range valid dan saling overlap. Go bbolt menerima overlap. Penulis menambah fixture oracle untuk membuktikan RED→GREEN; review independen atas fix belum dilakukan.
- Scope10 review menemukan P1 bahwa extractor tidak menghapus trailing slash dari client ID, sedangkan test baru mengharapkan `cli`; P2 listener test memakai `/dns-query/kid/` padahal Go default route tanpa slash tidak cocok. Go unit baseline `clientid_slash` lulus; writer sekarang bekerja di worktree terdaftar `.worktrees/s1-os` untuk menyamakan test dengan route Go lalu membuat fix test-first. Reviewernya tidak menjalankan Cargo.
- Tiga agen aktif sekarang: bbolt overlap P2 author, DNSProxy wrapper author, dan DNSForward author. DNSForward writer menunggu lane Cargo; DNSProxy writer juga menahan build. Setelah bbolt P2 selesai, slot fuzz 600 s harus dijalankan sebelum lane dilepas.

## Bbolt final P2 verification 2026-12-28

- Final bbolt source commit `c55f730e` was independently reviewed; no new finding beyond the fixed overlap issue. Coordinator reran the post-fix file-script differential fuzz: PASS 603.90 s, seed `2026122601`, 530 files, 1,118,417 script lines, 0 differences.
- Coordinator reran final `agh-bbolt --all-targets`: 9 unit + 17 DB PASS, 4 gob PASS, 1 ignored, 0 failures. This includes both sparse bounded children (far-offset entry and empty overflow), overlapping leaf ranges, and the 17 MiB page test. DB script fuzz: 3 files/2,821 lines/0 differences; gob: 72,667 random streams/0 differences.
- Coordinator also reran package fmt check, clippy `--all-targets -- -D warnings`, and AArch64 check: PASS. Commit `c55f730e` remains unmerged pending integration/review sequencing.
- The 600s fuzz attempt on intermediate `8a04fb33` was stopped with exit 130 after the overlap finding and is not counted. The qualifying 603.90s result is on `c55f730e`.
- Three agents now work on DNSProxy wrapper, Scope4 user parity, and read-only review of final bbolt. Workspace gate, integrated scopes, DHCP privileged-port veth, app replay and other PROMPT.md §9 gates remain open.

## DNSProxy wrapper and bbolt review update 2026-12-28

- DNSProxy wrapper fix commit `b54f68e8`: helper RED 0/2 before fix, GREEN 2/2 after. Coordinator reran isolated `agh-dnsproxy --all-targets`: 14 lib + 10 behaviour + 10 oracle + 42 transport tests PASS. Oracle random phase: 113 scripts, 0 differences. Coordinator fmt and clippy PASS; AArch64 is BLOCKED because `aarch64-linux-gnu-gcc` is absent. Independent review is still running; full cross-crate DNSCrypt path remains pending merge of `d63fc2c9`.
- Independent review of bbolt commit `c55f730e` found another P2: per-entry `Vec` copies can amplify many overlapping references to one large value into tens of GiB. The two-entry overlap fixture does not cover that case. `c55f730e`’s 603.90s fuzz and package gates remain evidence for that source, but are not final once the new allocation fix changes it. Author is adding a many-overlap bounded-memory fixture/fix; a new post-fix 600s run is required.
- DNSForward author is back on `.worktrees/s1-os`; Go baseline is green, and the default-route test will use `/dns-query/kid` while the direct extractor test models Go’s custom trailing-slash route.
- Current three agents: bbolt memory-amplification author, DNSProxy wrapper reviewer, and DNSForward author. Scope4 user P2 work is paused with two test-only edits in `.worktrees/s5-dnscrypt`; no Cargo or lock changes there.

## Coordinator follow-up while bbolt fuzz runs 2026-12-28

- On final source `a4048752`, coordinator reran `agh-bbolt --all-targets`: 9 unit + 18 DB + 4 gob pass, 1 ignored. The new 65,535-descriptor / 1 MiB shared-value bounded-memory case passes. Short DB differential: 3 files/2,821 lines/0 differences; gob: 72,420 streams/0 differences. Coordinator fmt, clippy and AArch64 checks pass. The final coordinator 600s DB fuzz on `a4048752` is currently running; no result is claimed yet.
- DNSProxy wrapper commit `b54f68e8` has independent read-only review PASS. Coordinator all-targets in isolated loopback: 14 lib + 10 behaviour + 10 oracle + 42 transport pass; oracle phase 113 scripts/0 differences. fmt/clippy pass; AArch64 is BLOCKED by missing cross GCC. Full integration with DNSCrypt `d63fc2c9` remains pending merge.
- The current retained `rust/target/coord/test.log` contains seven DNSCrypt socket-permission failures and no `agh-slice` target. An older REPORT paragraph says `same_replies_as_goslice` failed with ENOENT, but the retained log does not substantiate it. Prebuilt Rust/Go artifacts exist; an agent is inspecting the exact prior evidence without Cargo. Run and retain a fresh gate log after the current lane.
- Active agents: Scope4 user parity author, Scope10 DNSForward author, and read-only investigation of the historical `agh-slice` gate report. No other Cargo work overlaps the coordinator bbolt fuzz.

## Live continuation checkpoint

- bbolt source `a4048752`: coordinator reran `agh-bbolt --all-targets` (9 unit + 18 DB + 4 gob passed; 1 ignored), fmt, clippy `-D warnings`, and AArch64 check. Final post-change differential fuzz passed in 604.41 s (seed `2026122601`, 551 files, 1,174,905 script lines, 0 differences). Independent review found no source issue; one evidence gap remains in the bounded 65,535-descriptor test: assert the large value length and endpoint bytes, not only nested buckets, before merge.
- DNSForward source `a05fff52`: coordinator reran all-targets in an isolated loopback namespace (1 unit + 28 behaviour + 4 listener + 4 oracle passed); 11 fixed cases/47 queries and 908 random cases/5,980 queries/10 s had 0 differences. fmt and clippy `-D warnings` passed. AArch64 remains blocked by missing `aarch64-linux-gnu-gcc`; independent review is in progress.
- Scope 9 static review at `s1-json` HEAD `750ab4dc` found two P2 parity gaps: `agh-stats::tick` replaces the current unit before `db.begin()` succeeds, risking lost counters on transaction-open failure; initial ignored-config GET responses serialize `[]` in Rust while Go emits `null`. The worktree was clean; no tests or changes were made during review. These need RED-to-GREEN regressions and independent follow-up review.
- Exactly three subagents are active: Scope4 `agh-user` author (Cargo lane released), Scope8 `agh-client` author (static audit; no Cargo), and read-only DNSForward reviewer. The coordinator serializes builds and refills a slot when an assignment completes.
- No §9 completion checkbox is established by these package results. Workspace gate, integration merges, DHCP namespace/veth, app replay/diffs, one-million-query multi-protocol `dnsdiff`, per-parser one-hour fuzz, two-hour soak, dependency audits, standalone binary, and final benchmark remain open.

## Follow-up review finding

- Independent Scope10 review completed on clean `a05fff52`: P2, the listener accepts `/dns-query/kid/` and extracts `kid`, while Go's default route is `/dns-query/{ClientID}` without a trailing slash and does not dispatch this path to DoH. The slash form only matches an explicitly configured slash route. Add a listener-level Go differential regression and make extraction conditional on matched route semantics. No reviewer tests were run. Scope10 author follow-up is queued after the current Scope8 assignment.
- Scope4 author now has the Cargo lane after coordinator updated only `.worktrees/s5-dnscrypt/rust/Cargo.lock` for direct `blowfish`; root lock stays unchanged until merge. The active reviewer moved to Scope2 `agh-urlfilter` at current worktree HEAD. Exactly three subagents remain active.

## Scope2 review and next slot

- Independent static review of `agh-urlfilter` PASS at clean HEAD `5eab5657`: no P1/P2 source mismatch found; ADR-006 shortcut ordering and ADR-013 regex translation/cache match the reviewed Go behavior. The reviewer checked the current Go-test map and synthetic per-rule memory method. Reported 600 s fuzz and memory figures remain author-recorded, not coordinator-rerun; the full multi-scenario benchmark is still open.
- The reviewer was reassigned to author the DNSForward route P2 on `.worktrees/s1-os` after its independent review. Scope4 owns Cargo during its final bcrypt campaign; DNSForward and Scope8 remain static until the lane is released. Exactly three subagents are active.
- Scope8 `agh-client` at `c8e0ed28`: Go concurrency oracle passed 3/3 for lease refresh serialization; the matching Rust regression is written but the RED run awaits Cargo. Author moved `Storage::update_dhcp` to lock state before reading leases, matching Go and preventing a stale concurrent snapshot from overwriting newer state. Source fix is unverified until the lane opens.
- DNSForward author has passed Go baseline `TestClientIDFromDNSContextHTTPS/{clientid,clientid_slash}` and added a Go oracle proving the default route rejects `/dns-query/kid/` while an explicit slash route returns `kid`. Rust behavior/listener regressions are written; RED and source fix await Cargo. Planned fix keeps the default route strict and exposes explicit matched-route behavior for custom slash routes.

## Scope4 coordinator verification

- Commit `ddb09372` (`wip: match Go bcrypt salt line breaks`) is clean in `s5-dnscrypt`. Coordinator reran `agh-user --all-targets`: 11/11 PASS in 58.58 s, including the bcrypt salt CR/LF and session safety-exception tests. `cargo fmt -p agh-user -- --check`, clippy `--all-targets -- -D warnings`, and `cargo check --target aarch64-unknown-linux-gnu` PASS.
- Coordinator's post-commit bcrypt differential fuzz is running with `AGH_FUZZ_SECONDS=600`; no result is claimed yet. Author reported 601.28 s / 489,576 cases / 221,869 accepted / 0 mismatches, but this is not substituted for the coordinator run.
- Independent read-only review of Scope4 is active. The Go panic on a one-byte session key is explicitly recorded as a tested safety exception; full workspace rerun and integration merge remain open.

## Scope4 independent-review follow-up

- Read-only review of clean `ddb09372` found no source mismatch in the tested bcrypt/session behavior, but two P2 evidence/hygiene findings: CR/LF salt coverage only exercises four ignored bytes (Go accepts 0/4/8/12/16/20), and `bcrypt.workspace` is unused after switching the implementation to Blowfish. The Go-test map also omits the new CR/LF test.
- The original coordinator 600 s fuzz process is still running the already-built `ddb09372` test binary. The author is preparing those test/map/dependency follow-ups without Cargo; a new coordinator 600 s run and final gates will be required on the follow-up commit. Scope8 author has resumed static-only work; DNSForward remains static-only. Exactly three subagents are active.
- Coordinator fuzz on `ddb09372` completed PASS: 601.41 s, 491,865 cases, 222,879 accepted, 0 mismatches. This is valid for that source but does not close the review's added test-coverage/dependency findings. Cargo is released to DNSForward for two focused RED tests; Scope4 and Scope8 stay static.
- Scope4 author prepared six Go-verified cost-4 hashes for CR/LF counts 0/4/8/12/16/20 (decoded salt lengths 16/13/10/7/4/1); each is accepted by Go, and Rust assertions require the same. It removed unused direct `bcrypt`, updated the test map/HANDOFF, and made no source change. Coordinator lock sync and final reruns remain open.
- DNSForward RED: direct behavior test `default_route_does_not_capture_a_trailing_slash_client_id` failed as intended (`Some("cli")` vs `None`). The listener test could not reach its assertion because loopback bind is denied; rootlesskit/direct unshare also fail in this sandbox. Source fix is now being implemented without Cargo.
- Scope4 follow-up is commit `7d304d6d`; its worktree is clean. The six valid hash fixtures, Go-map entry, HANDOFF update, unused dependency removal, and coordinator lock sync are committed. No tests ran on this follow-up yet. Scope10's route-aware source change is now in `s1-os` and has the Cargo lane; Scope4 and Scope8 stay static.

## Live continuation checkpoint after Scope10 review (2026-12-28)

- DNSForward `s1-os` commit `87ee56ec` fixes custom suffix route subtree matching. The new Go oracle and Rust test passed; RED was `None` vs `Some("kid")`, exact GREEN 1/1, route group 5/5. Coordinator reran the custom-suffix Go test with a writable temporary GOCACHE: PASS (0.005 s); the first attempt failed only because the default cache was read-only, and the temporary cache was removed. Independent re-review returned MERGE. Author reports fmt/clippy PASS. Full all-targets is not PASS: 1 unit + 13 behavior tests passed, 19 behavior tests failed before assertions on loopback bind; listener/oracle targets were not reached. AArch64 is blocked by missing `aarch64-linux-gnu-gcc`; no 600 s fuzz ran. The route-aware API still needs Scope12 outer-router wiring.
- Scope8 `agh-client` commit `f93cd81` is clean in `.worktrees/prep-dhcp`. Independent review returned MERGE: Rust `update_dhcp_with` locks state before lease read, and its `try_lock == WouldBlock` unit test deterministically fails on the old order. Go has the same lock-before-Leases order. Reviewer noted the Go concurrency test still has a 2 s negative timeout; the deterministic proof is the Rust unit test. Owner reports deterministic RED/GREEN, Go oracle 3/3 + full oracle 6/6, all-targets (26 unit, 1 fuzz, 1 gotests, 6 identity, 5 IPSET, 1 oracle, 9 storage), fmt/clippy/AArch64 PASS; coordinator reruns remain open.
- Scope6 DHCP is active on existing `prep-dhcp`; latest committed DHCP source `eb4f72fe` includes the exact DHCPv6 regression. Agent Go oracle reports 170 passed, but coordinator rerun and its 601.32 s fuzz claim remain open. Veth low-port tests remain permission-blocked under `PROMPT.md` §11.
- bbolt `9a725804` is merged into `rust-rewrite` at `d06edfb2`. Independent review returned MERGE. Coordinator all-targets passed (9 unit + 18 DB + 4 gob, 1 ignored); fmt, clippy `-D warnings`, AArch64 passed. Coordinator post-change differential fuzz passed 600.33 s, seed `2026122601`, 568 files, 1,203,868 script lines, 0 differences.
- Scope7 Go baseline passed all 6 packages inside an isolated namespace after host loopback binds were denied. The agent mapped parser, engine, and operation fuzz commands; no Scope7 Rust tests/fuzz have been coordinator-run yet.
- Scope5 DNSCrypt test-only WIP commit `fc8ba86d` adds a synthetic certificate field-offset Go oracle/Rust case; Rust test, package gates, independent review and 600 s UDP fuzz remain open. Its author is currently preparing Scope9 P2 fixes without Cargo.
- Current three agents are Scope7 filtering author in `prep-runtime`, Scope6 DHCP author in `prep-dhcp`, and Scope9 querylog/stats P2 author in `s1-json`. `python3 rust/tools/features.py` reports `0/447` rows marked done; this reflects the unfilled proof matrix, not zero implemented code. No §9 completion checkbox is newly proven by this checkpoint.
- Exactly three subagents are active. No full-workspace gate or PROMPT.md §9 checkbox is newly proven by this checkpoint.

## Stop checkpoint 2026-12-28 20:05 +07

- User requested stopping all subagents. The three active agents (`bbolt_sparse`, `dhcp_fix`, `dnscrypt_udp`) were interrupted. Their last assignments were read-only DNSProxy review, DHCP continuation, and Scope9 querylog/stats fixes. No final DNSProxy review report arrived before stop.
- Root `rust-rewrite` was clean at `6a44f365`; bbolt merge `d06edfb2` is included. No Cargo, rustc, or Go process remained after stop.
- A post-bbolt `cargo test --workspace` run was interrupted by coordinator Ctrl-C at `agh-slice` parity, exit 130. It is inconclusive, not a PASS and not a test assertion failure. Tests printed as passed before interruption do not replace a completed workspace run. Temporary adapter and caches created for this run were removed.
- Latest agent changes are preserved at `.worktrees/s1-json` commit `8148a420` (`wip: stage querylog and stats parity fixes`). It adds initial querylog/stats config null parity cases and a stats transaction-begin failure regression. No Go/Rust test ran after this commit. Inspect `begin_then_rotate`: the saved diff still rotates `state.current` before transaction begin succeeds, so the new failure test is expected to remain red until fixed.
- At main, `python3 rust/tools/features.py` remains `0/447`. This is the completion-proof matrix count, not a source-code rewrite percentage. Other §9 criteria remain open unless separately proven by exact source-specific evidence elsewhere in this report.
- Resume instructions and per-worktree state are in [PROMPT-RESUME-2026-12-28.md](PROMPT-RESUME-2026-12-28.md). It supersedes stale counts and assignments in the older `PROMPT-LANJUT.md`; actual Git state takes precedence.

## Koordinator melanjutkan pekerjaan 2026-12-28

- Tiga slot penulis saat ini digunakan Scope 9 (`s1-json`), Scope 7 (`prep-runtime`), dan DHCP Scope 6 (`prep-dhcp`). Scope 7 memegang satu-satunya lane Cargo untuk parser differential 600 s; Scope 9 dan DHCP menyiapkan audit/oracle/tes tanpa kompilasi sampai lane dibuka. Koordinator belum menjalankan build Cargo bersamaan.
- Koordinator mengambil verifikasi DNSCrypt Scope 5 pada `.worktrees/s5-dnscrypt` HEAD `fc8ba86d`. Diff baru adalah synthetic certificate wire-offset case; byte/signature fixture eksternal tidak disalin. `go test -count=1 ./rust/oracle/dnscrypt` → PASS (0.017 s); `go vet ./rust/oracle/dnscrypt` → PASS (exit 0, tanpa diagnostik); `gofmt -d rust/oracle/dnscrypt/main_test.go` kosong. Go cache/temp berada di worktree.
- Tes Rust baru `synthetic_certificate_fixed_fields_match_go_wire_offsets`, package gates, review independen untuk perubahan baru, dan UDP/TCP differential fuzz 600 s masih harus dijalankan saat lane tersedia. Tidak ada hasil §9 baru yang diklaim.

## Verifikasi dan antrean setelah koordinator lanjut

- Scope 9 pada `.worktrees/s1-json`: koordinator menjalankan `go test -count=1 ./rust/oracle/querylog ./internal/querylog ./rust/oracle/stats ./internal/stats` pada HEAD `af21d7aa`; PASS dengan waktu paket 26.095 s, 1.292 s, 5.004 s, dan 0.086 s. `go vet` pada empat paket yang sama keluar 0 tanpa diagnostik. Penulis membuktikan RED untuk transaksi-begin (current unit berubah dari 500000 ke 500001), initial ignored config (Rust `[]` vs Go `null`), serta differential querylog (1 beda dari 92 fixed). Penulis kemudian melaporkan focused GREEN: 1/1 stats transaction, 1/1 stats null, querylog 92 fixed + 2.000 acak seed 1/0 beda. GREEN dan source fix belum dijalankan ulang koordinator; full package/fuzz/review belum ditutup. Penulis sedang menambahkan querylog explicit-empty `[]` coverage.
- DHCP Scope 6 pada `.worktrees/prep-dhcp`: koordinator menjalankan `go test -count=1 ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` pada commit `cdf6a469`; PASS (11.822 s, 0.053 s, 1.047 s), dan `go vet` ketiga paket keluar 0 tanpa diagnostik. Penulis menambah test-only `v6_static_lease_solicit_and_request_match_go` pada commit `25cc93f`; author melaporkan Rust 1/1 PASS dalam 34.39 s. Koordinator belum menjalankan Rust test tersebut. Tidak ada DHCP production change pada commit baru dan tidak ada veth/port rendah yang diuji.
- Scope 7 pada `.worktrees/prep-runtime`: author campaign parser di HEAD `195e350b` melaporkan PASS 600.13 s, seed `2026122801`, 1,950,860 kasus, 0 crash/beda. Klaim ini belum dijalankan ulang koordinator. Docs audit ada di `77c3557`; check_host dan ops 600 s, package gates, RSS/memory rounds, AArch64, serta independent review tetap open.
- Scope 8 `agh-client`: koordinator menjalankan ulang `go test -count=1 ./rust/oracle/client` pada worktree `prep-dhcp` HEAD `f93cd819`; PASS 6.471 s. Rust package test dan Scope8 final fuzz tetap belum coordinator-verified.
- Build queue saat ini satu Cargo task pada satu waktu: Scope 9 author menjalankan combined querylog+stats all-targets setelah focused RED/GREEN; DHCP menunggu, Scope 7 menunggu check_host campaign. Koordinator menjalankan Go/static review saja dan tidak menambah build bersamaan. Tidak ada scope baru yang merged.

## Antrean lanjutan 2026-12-28 21:28 +07

- Scope9 author telah menyimpan source/test fix pada `.worktrees/s1-json` commit `7f9409e`. Agent melaporkan RED→GREEN untuk transaction-begin dan initial nil config; explicit-empty querylog case ditambahkan. Agent `cargo test --all-targets` gabungan PASS: querylog 3 unit + 9 core + 1 oracle; stats 1 unit + 5 core + 3 oracle; example 0 test. Belum ada fuzz 600 s setelah perubahan, review independen, atau rerun koordinator. Cargo lane sudah dilepas.
- Scope7 menjalankan campaign kedua `differential_filtering_fuzz`, seed `2026122802`, 600 s pada source `195e350b`; tidak boleh ada Cargo lain sampai selesai. Campaign parser 600.13 s/1,950,860/0 beda tetap bukti agent dan belum coordinator-rerun.
- DHCP `prep-dhcp` HEAD `25cc93f` menambahkan test-only static DHCPv6 SOLICIT→REQUEST. Koordinator telah menjalankan Go oracle tiga paket + `go vet` tanpa diagnostik; agent melaporkan focused Rust test 1/1 PASS/34.39 s, belum rerun koordinator. DHCP agent dialihkan sementara menjadi reviewer read-only untuk Scope9.
- Scope9 review sedang berjalan secara independen terhadap `7f9409e`; penulis menahan perubahan/build sampai reviewer melapor. Koordinator belum menjalankan Rust Cargo selama check_host fuzz.
- Root `rust-rewrite` masih pada `482e9547` sebelum commit update laporan berikutnya. Tidak ada merge scope; seluruh §9 tetap belum lengkap.

## Koordinator verifikasi Go tambahan

- Scope 4 Go baseline, dari root `rust-rewrite` sebelum pencatatan ini: `go test -count=1 ./rust/oracle/config ./internal/configmigrate ./internal/configmgr ./internal/aghnet ./internal/aghtls ./internal/aghuser ./internal/home` → PASS dalam isolated user/network namespace; durasi per paket 3.476 s, 0.264 s, 0.009 s, 0.015 s, 0.918 s, 0.407 s, 1.541 s. `go vet` tujuh paket → exit 0, tanpa diagnostik. Ini hanya baseline Go, belum memverifikasi `agh-config` di Rust. Worktree idle `prep-config` dipastikan ancestor lalu fast-forward ke `rust-rewrite`; HEAD-nya sekarang `9f414b6c`, tanpa perubahan unik yang hilang.
- Scope 8 oracle Go pada `.worktrees/prep-dhcp` HEAD `f93cd819`: koordinator `go test -count=1 ./rust/oracle/client` → PASS 6.471 s. Tidak ada Rust test dijalankan untuk Scope8 pada verifikasi ini.
- Scope 6 Go baseline pada `.worktrees/prep-dhcp` HEAD `cdf6a469`: koordinator `go test -count=1 ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` → PASS (11.822 s, 0.053 s, 1.047 s); `go vet` paket yang sama → exit 0. Agent Rust focused test dari commit `25cc93f` belum diverifikasi ulang koordinator.
- Semua hasil di atas adalah baseline Go dan tidak menutup syarat paritas Rust, fuzz, lint, review, atau integrasi.

## Review independen Scope 9

- Reviewer read-only `dhcp_scope6` menilai commit Scope9 `7f9409e` / `4ffcde2`: `FIX FIRST`, P2 evidence gap pada `agh-stats/tests/oracle.rs:312`. Rust memiliki initial GET `ignored:null` dan PUT `ignored:[]`, tetapi tidak ada PUT valid `ignored:null` lalu GET yang membuktikan nil tetap terjaga. Reviewer tidak menemukan mismatch pada state nil-vs-empty yang sudah diuji, dan mengonfirmasi transaksi mulai sukses sebelum current unit dirotasi. Tidak ada Cargo/test dijalankan oleh reviewer.
- Penulis Scope9 diaktifkan kembali untuk menambah Go-backed PUT-null→GET case dan menutup map/HANDOFF. Scope7 sedang memegang Cargo untuk check_host 600 s; penulis Scope9 menyiapkan oracle/test tanpa compile. Re-review independen dan coordinator rerun tetap wajib.

## Follow-up saat Cargo queue berjalan

- Scope9 author menambah test-only stats PUT `ignored:null`→GET dan memperbarui test map/HANDOFF pada commit `a6c81e4`. Direct Go oracle baseline yang dilaporkan author menghasilkan `200 200` dengan `ignored:null`; belum ada Rust run untuk test baru. Source production tidak berubah. Independent re-review dan coordinator test tetap pending.
- Scope7 check_host campaign seed `2026122802` berjalan pada worktree HEAD `77c35578`; agent memperkirakan enam menit elapsed tanpa mismatch. Hasil final belum ada.
- Independent reviewer untuk DNSCrypt delta `fc8ba86d` memberi `MERGE`: test synthetic 124-byte layout cocok dengan v0.0.3 offsets; Go unmarshal memeriksa serial/construction/dates, oracle round-trips wire, dan external fixture/signature tidak disalin. Reviewer tidak meninjau seluruh crate dan tidak menjalankan Cargo. Package gates dan fuzz tetap open.
- Koordinator memperbaiki ADR-016 agar mencatat port YAML `go.yaml.in/yaml/v4` yang benar pada `agh-config`, dan menambahkan tiga perbedaan YAML yang sudah dicatat di crate HANDOFF ke `KNOWN_BUGS.md`. Perubahan ini dokumentasi saja; belum dikomit dan tidak mengubah runtime.

## Update lane berikutnya

- Scope9 latest HEAD `a6c81e47` menambahkan tes-only valid stats PUT `ignored:null`→GET, bersama Go baseline/map/HANDOFF. Tidak ada source production change. Re-review independen sedang berjalan; Rust test belum dijalankan karena Scope7 sedang memegang Cargo.
- DHCP latest HEAD `faa77fea` menambah `Step::Lookup` IPv6 setelah static lease handshake pada test-only case. Ini mengubah fixture Rust setelah klaim focused 1/1 pada `25cc93f`; hasil lama tidak mencakup lookup baru dan tidak memenuhi verifikasi commit ini. Koordinator harus rerun exact test nanti. DHCP author menunggu lane dan no veth/low-port test ran.
- Scope7 `check_host` fuzz seed `2026122802` masih berjalan pada `77c35578`, sekitar 8 menit elapsed pada laporan agen, tanpa mismatch sejauh itu. Tunggu 600 detik penuh dan minta hitungan final; hasil belum PASS coordinator.
- Root `rust-rewrite` HEAD `8986ad86`; `prep-config` yang tadinya tertinggal telah di-fast-forward agar sama dengan root. Scope4 Go baseline coordinator PASS, tetapi Rust test/review/fuzz tetap open.

## Verifikasi koordinator lanjutan 2026-12-28 21:49 +07

- DHCP Scope6 worktree `.worktrees/prep-dhcp`, commit `33109720` (`wip: cover DHCPv6 lookup expiry`): koordinator menjalankan ulang tepat dua tes pada versi terbaru, `v6_static_lease_solicit_and_request_match_go` (1/1 PASS, 1.07 s) dan `v6_dynamic_mac_lookup_expiry_and_absence_match_go` (1/1 PASS, 1.57 s). Keduanya memakai `cargo test --offline --manifest-path rust/Cargo.toml -p agh-dhcp --test service <nama> -- --exact --nocapture` lewat `rust/tools/slot.sh`, `RUSTUP_TOOLCHAIN=1.97`, `CARGO_BUILD_JOBS=2`. Ini hanya menutup dua regresi, bukan package gates, fuzz 600 s, DHCP namespace/veth, atau Scope6.
- Scope9 `.worktrees/s1-json`: koordinator mengulang `cargo test --offline --manifest-path rust/Cargo.toml -p agh-querylog -p agh-stats --all-targets` pada test commit `a6c81e47` (worktree docs HEAD `449cc71b`). PASS: querylog 13 tes, stats 9 tes, example 0. Termasuk GET ignored-null dan PUT `ignored:null`→GET; fuzz 600 s dan final gates masih terbuka.
- Scope7 `.worktrees/prep-runtime` HEAD `8bbe3ac0`: agen memulai operasi differential fuzz 600 s, seed `2026122803`, `differential_operations`. Sedang berjalan; belum ada hasil PASS koordinator. Tidak ada Cargo lain boleh berjalan sampai campaign selesai.
- Tiga subagent aktif: Scope7 fuzz; Scope6 agent sebagai author bbolt P2 follow-up; Scope9 agent sebagai reviewer read-only DHCP. Root memegang pemeriksaan dan dokumentasi koordinator; batasnya tiga subagent + koordinator. Tidak ada perubahan crate utama atau merge pada checkpoint ini.
- Root `rust-rewrite` masih `184fbf02` sebelum commit pencatatan ini. Feature proof matrix tetap 0/447; seluruh kriteria akhir §9 belum terbukti. DHCP low-port/veth tetap tidak dijalankan karena batas izin §11.
- Koordinator menjalankan ulang `python3 rust/tools/features.py`: tetap 0/447, rincian kategori berjumlah 447. Ini hitungan baris proof yang belum ditandai, bukan persentase baris kode.
- Review independen bbolt pada `.worktrees/s-bbolt` `9a725804` menemukan P2 alokasi: `page.rs:235-287` mengumpulkan semua key/value range leaf, lalu `db.rs:272-317` mengalokasikan/membaca semua union sebelum `find` memilih entry di `db.rs:416-426`. Nilai besar berbeda yang tidak diminta bisa memaksa alokasi besar; overlap test identik 1 MiB tidak membuktikan kasus sparse large-distinct. Author follow-up aktif; perlu fixture Go-valid dan lazy/on-demand read, final fuzz/gates setelah perubahan, lalu reviewer independen lain.
- Bbolt test-first commit `59b86762` sekarang ada di `s-bbolt`: author menambahkan Go-valid sparse 512 MiB value terpisah dari small bucket, test bounded-child, dan oracle/map. Author melaporkan Go oracle PASS 0.019 s; koordinator belum rerun. Belum ada perubahan production bbolt; Rust RED masih menunggu Cargo lane.
- Scope7 author melaporkan operasi fuzz seed `2026122803` gagal pada 334.94 s/sequence 185 dengan mismatch status, exit 101. Full mismatch output tidak tersimpan. Rerun koordinator kemudian melewati 600 s tanpa mismatch; simpan kedua hasil dan selesaikan analisis race sebelum menutup temuan.
- Rerun koordinator pada Scope7 HEAD `8bbe3ac0` selesai PASS 601.70 s: seed `2026122803`, 357 sequences/28.560 operations, 0 mismatch, exit 0. Ini tidak meniadakan author-run mismatch sequence 185 karena uji memakai update loop asynchronous dan 20 ms sleep bukan completion barrier; reviewer menemukan potensi race pada Go `updatesLoop` vs `EnableFilters(false)`. Scope7 tetap ISSUES sampai failure dapat dijelaskan/replay dan solusi deterministik diuji ulang.
- Bbolt test-first commit `59b86762`: koordinator rerun Go oracle `go test -count=1 ./rust/oracle/bbolt` → PASS (0.019 s). Exact new Rust regression via `slot.sh` → RED seperti diharapkan: child mencoba alokasi 536.870.930 byte dan abort (SIGABRT), parent assertion gagal pada `tests/db.rs:496`. Author sekarang mengimplementasikan lazy/on-demand read; setelah source fix wajib GREEN, semua package gates, fuzz 600 s pasca-perubahan dan review independen baru.
- Scope12 prep `.worktrees/prep-config` commit `1818a4cd` memetakan seluruh 73 route (11/39/23) dan mencatat tiga route tanpa `app-cases`: DHCP interfaces, update, install configure. Go oracle cases sedang disiapkan; belum ada `agh-home` Rust crate atau route replay evidence.
- Scope7 test-only commit `f03f2932` menambahkan opt-in `AGH_FUZZ_SEQUENCE` untuk replay sequence tunggal; default deadline-based fuzz path tetap berjalan untuk semua sequence. Agent menjalankan rustfmt/diff check saja; koordinator belum rerun. Ini perubahan test harness setelah rerun 601.70 s pada `8bbe3ac0`, jadi hasil campaign tersebut bukan final pasca-commit. Exact sequence 185, independent review, dan fresh 600 s run menunggu Cargo.
- Independent read-only review of Scope12 map `1818a4cd` PASS with no P1/P2: 73 routes, W1–W4 partitions 11/39/23, three no-app-case IDs, and Scope7/10 route-map reassignment notes match current inventory. It did not review uncommitted home oracle work or run any test; route cases and all implementation evidence remain open.
- Koordinator ran the two new Scope7 replay-hook unit tests on `f03f2932`: env parser PASS, sequence-state pin FAIL (`actual 0xb455ff675eafb382`, expected `0x8b19702ddf60ecc1`). An isolated `AGH_FUZZ_SEQUENCE=185` invocation passed 1 sequence/80 ops, but because the pin fails it is not proven to replay the author’s original sequence and does not resolve the reported mismatch. Scope7 author is fixing the draw-skip validation; no fresh fuzz claim applies to `f03f2932` yet.
- Bbolt production fix is committed in `s-bbolt` as `629cd9d1` (`wip: read bbolt values on demand`). Author reports focused GREEN, all-targets (9 unit/19 DB/4 gob, 1 ignored), fmt, clippy and AArch64 PASS; coordinator has only verified the pre-fix RED and Go oracle (0.019 s on `59b86762`). Author post-fix 600 s fuzz is now running; rerun all final claims independently before merge.
- Scope12 route oracle author commit `0c1ebf86` adds the three missing route cases/overlay/map. Static syntax checks are author-reported PASS; Go oracle/app replay remain unrun. Full first-run install configure/write/restart/re-registration remains explicitly open.
- Current subagents: bbolt author post-fix fuzz; Scope7 replay-hook repair without Cargo; Scope5 DNSCrypt independent read-only full-crate review. Scope12 route-case author is finished. Root keeps the sole-build lane serialized and reruns every claimed PASS before merge.
