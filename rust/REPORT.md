# Bukti penerimaan rewrite Rust

Snapshot historis saat pengguna meminta stop pada 2026-12-27 WIB; bukti baru dari resume dicatat di bagian bawah. Bukti berasal dari branch `rust-rewrite` atau commit worktree yang disebutkan. Hasil Go lawan Go menguji harness. Bukti itu belum masuk hitungan paritas binary Rust.

## Kebenaran dan integrasi

| Syarat | Bukti saat ini |
|---|---|
| [ ] Semua baris fitur lulus | Main branch `python3 rust/tools/features.py`: **0/447**. Unmerged harness branch `f8e8d5eb` marks 3 directly evidenced rows (`app:permcheck`, `file:pidfile`, `file:stats.db`), output **3/447**; 444 remain unmarked and the branch is not integrated. |
| [ ] Padanan tes Go lengkap | Tes crate awal tersedia. Daftar padanan dan pengecualian semua scope belum lengkap. |
| [ ] ≥1 juta query, 0 beda, semua protokol | Binary Rust lengkap belum tersedia. Pada `harness` `143119c0`, uji Go lawan Go untuk `fastest-addr` dan `aged-data` mencatat 0 perbedaan tetap dan 0 paket hilang di tiap sisi. `aged-data` mencatat satu selisih TTL sementara. |
| [ ] App replay 100%, gate, installdiff, authdiff | Hasil Rust lengkap belum tersedia. |
| [ ] Migrasi semua skema dan data dua arah | Go oracle follow-up `prep-config` `464e54d0` adds a 66-row test map, direct migration coverage for current schemas 0–34 with full payload comparison against stepwise output, and 19 focused cases. Seven Go packages and vet pass. W1 review commit `f659f3fe` marks five test-map rows partial where `TestUpgradeSchema5to6`, `TestUpgradeSchema8to9`, `TestAddQUICPort`, `TestValidateCertificates`, and `TestDefaultManager_HasIPAddrs` still omit listed input variants. `aghnet` interface/hosts and unexported `home.configFilePath` also remain documented gaps. Bbolt has five Go-written stats units read by Rust and checked after Go reads Rust writes. Full Rust config/storage parity remains open. |
| [ ] Playwright dengan frontend asli | Belum dijalankan pada Rust. |
| [ ] DHCPv4/v6 di namespace | `prep-dhcp` `9e36a917` menambah oracle Go v4/v6 untuk NAK/renew/release/decline/relay/options, DHCPv6 advertise/request/confirm/info/renew/rebind/release/decline/options, config/legacy validation, route validation/static CRUD, dan `GO-TEST-MAP.md`. `go test` 660 passed/3 packages + `go vet` lulus. Rust parity dan tes veth belum ada; `rootlesskit unshare -nm` tetap gagal menulis `uid_map`, jadi namespace belum terbukti. |
| [ ] Fuzz 1 jam per parser | Fuzz 600 detik `agh-base` lulus (21 tetap, 29.987.400 acak, 0 beda, `seed 2026122601`). `agh-urlfilter` previous corpus lulus 600.005s (5,848 fixed, 3.743.328 generated, 0 beda, seed `2026122601`); the corpus now has 5,866 fixed cases after review follow-up, and its final 600s rerun is in progress. `agh-bbolt` scripts fuzz lulus (567 file, 1.203.595 baris, 602,19s) dan gob fuzz lulus (14.016.855 streams, 600,30s); `agh-dnsproxy` final fuzz lulus 15.930 scripts/601,64s. DNSCrypt final post-fix fuzz PASS 600.42s/28,943,698/0 diff (seed 1879181995). `agh-os` 600s rerun and `agh-sys` 600s remain. Fuzz 1 jam per parser belum lengkap.
| [ ] Soak 2 jam | Belum dijalankan. |
| [ ] fmt, clippy, test, deny, audit dan aarch64 | Integrasi bbolt di `rust-rewrite` `98137bf`: fmt, clippy `-D warnings`, aarch64, dan full workspace tests PASS (197 passed, 1 ignored, 27 suites, 62.05s) lewat adapter sementara native `unshare -Urnm`, tanpa flag skip; direct RootlessKit uid_map gagal pada host. DNSCrypt worktree `7e74ea79`: full workspace PASS (197 passed, 0 failed, 0 ignored, ~57s wall) via the same no-skip adapter. Gate final setelah seluruh merge, `cargo deny` dan `cargo audit` belum dijalankan. |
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

- Branch utama `rust-rewrite` pada `d053842d`: baseline `cargo test --workspace` menjalankan mayoritas suite tetapi gagal di `agh-sys::services_same_as_go`. Error: `rootlesskit unshare -nm` gagal saat `newuidmap` menulis `uid_map` (`Operation not permitted`); proses memiliki `NoNewPrivs: 1`. Perintah langsung `rootlesskit unshare -nm true` memberi error sama. Tidak ada flag skip yang dipakai. Ulangi setelah merge; jangan menafsirkan kegagalan namespace sebagai hasil parity.
- Resume namespace alternatives (root worktree): `rtk unshare -Urnm true` lulus; `rtk unshare -Urnm ip link add adgtest0 type veth peer name adgtest1` lulus (ephemeral user+mount+network namespace, tidak ada interface di host). `rtk unshare --user --map-current-user --mount --net ip link add adgtest0 type veth peer name adgtest1` gagal `Operation not permitted`; RootlessKit nested in that namespace fails because it sees uid 0 and no subuid ranges. Ini hanya membuktikan pembuatan namespace/veth dasar, bukan DHCP or Rust app networking; tes protokol masih perlu.
- Go oracle config audit `prep-config` commit `caa086ca`: `rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-config/rust/target/oracle-config-audit-tmp go test -count=1 ./rust/oracle/config ./internal/configmigrate ./internal/configmgr ./internal/aghnet ./internal/aghtls ./internal/aghuser ./internal/home` → all 7 packages PASS (0,640s; 0,257s; 0,006s; 0,008s; 0,357s; 0,226s; 0,859s); matching `go vet` exit 0/no diagnostics. TMPDIR removed. HANDOFF lists edge tests still lacking oracle cases; no Rust parity claimed.
- Config oracle follow-up `prep-config` `464e54d0`: adds `GO-TEST-MAP.md` with 66 rows; direct migration now covers fixtures v1–v35 (current schemas 0–34) and compares full payloads with stepwise output, including `LegacyNoEtcHosts=false` at v34→35. Adds 19 focused cases for migration errors, DoH routes, TLS validation, user DB, session expiry and helpers. Seven Go packages, matching vet, gofmt and diff check PASS. Read-only review then marked five rows partial in `f659f3fe` because case variants remain absent; it also confirms `aghnet` interface/hosts behavior and unexported `home.configFilePath` are unresolved. No Rust parity claimed.
- Go oracle runtime audit `prep-runtime` commit `4b92f01c`: `rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/oracle-runtime-audit-tmp go test -count=1 ./rust/oracle/runtime ./internal/filtering/... ./internal/client ./internal/whois ./internal/querylog ./internal/stats ./internal/dnsforward` → 11 packages PASS; matching `go vet` exit 0/no diagnostics. TMPDIR removed. HANDOFF lists unrepresented Go cases, fuzz/bench/platform exclusions; no Rust parity claimed.
- W3 read-only audit of `prep-runtime` `4b92f01c`: no `GO-TEST-MAP.md`, HANDOFF has four broad oracle tests. Recheck `rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/runtime-audit-recheck-20261226 go test -count=1 ./rust/oracle/runtime ./internal/filtering/... ./internal/client ./internal/whois ./internal/querylog ./internal/stats ./internal/dnsforward` → 11 packages PASS; matching `go vet` exit 0/no diagnostics. Gaps identified: Scope 7 missing host-rule/hosts-container, parental, whitelist, client settings, DNS rewrites, rulelist/refresh, hashprefix and Safe Search cases; Scope 8 missing storage mutation/conflict, ARP refresh and rDNS/WHOIS subcases; Scope 9 missing querylog pagination/file-scan/disabled/client-search/backward-decode and stats unit/month/large-count/upstream/reset/recent coverage; Scope 10 has no full nine-stage trace/early-finish assertion and lacks DDR, DHCP restriction, response filtering, querylog/stats and PTR cases. Scope 12 admin-only handlers should remain separate. No Rust parity claimed.
- Worktree `prep-dhcp`, commit `9e36a917`: `TMPDIR="$PWD/rust/target/dhcp-tmp-final2" rtk go test -count=1 ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` → 660 passed in 3 packages; `rtk go vet ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` lulus. Temp dir dihapus. Oracle route/frame/config mapping ini masih persiapan Go, bukan bukti implementasi Rust.
- URLFilter audit and follow-up `fc88ab46`: `GO-TEST-MAP.md` covers 96 upstream Test/Fuzz names (29 urlfilter + 58 rules + 9 filterlist) with per-row mapped/partial/not-applicable reasons. Added exact DNS inputs for `TestEmptyNetworkEngine`, whitelist, important, IP, agh1950, simple basic rules including two GitHub false positives, DNS-visible `TestParseCTags`, and all eight `TestParseClients` spellings. Go test/vet, targeted oracle (5,848 fixed, 0 diff), all-target (3 match tests + oracle + example), fmt/clippy/aarch64 PASS. Final raw fuzz: `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp-urlfilter-audit-600s AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 rtk proxy env ...` — 5,848 fixed, 3,743,328 generated, 0 differences, 600.005001062s; total test 600.89s. Workspace passes via temporary native unshare adapter; plain RootlessKit uid_map is blocked. Independent review and per-rule memory/solo benchmark remain.
- Review DNSProxy `856af40f` found no source mismatch on routes, DNS64 code, cache/pending or ID handling; P2 coverage gap was closed by `bfaa0c91` fixed SOA TTL, CNAME, excluded AAAA and PTR cases. W1 independent review of follow-up PASS: cases map to Go `dns64_test.go:274-420`; oracle compares raw reply wire plus all four upstream counters. No review test rerun; W2 raw fuzz evidence is below.
- DNSCrypt `e03c399f` introduced certificate/framing/packet/client/server and proved Go↔Rust interop over UDP/TCP for both constructions. `b05f5de6` adds 2s first-frame and 8s idle TCP deadlines and wraps host lookup/connect/exchange in configured timeout. Go audit `e8445d06` maps 27 upstream tests (19 mapped, 7 partial, 1 N/A); 56 tests/7 packages and vet PASS. Audit found post-connect retry mismatched miekg/dns `Client.ExchangeContext`. Fix `3601be01` stops fallback after a connected exchange fails and adds a local regression while preserving fallback after refused dial. On `3601be01`, all-target 22 unit + 2 oracle, 100,472 generated/0 diff, fmt/clippy/aarch64 PASS; final fuzz PASS 600.42s/28,943,698/0 diff (seed 1879181995); W1 independent review PASS. Exact final command: `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s5-dnscrypt/rust/target/dnscrypt-verify-20261226 AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=1879181995 cargo test -p agh-dnscrypt --test oracle parsers_same_as_go -- --exact --nocapture`. Evidence commit `7e74ea79` records workspace test: direct no-skip run failed only at RootlessKit uid_map; identical suite passed via temporary adapter to `/usr/bin/unshare -Urnm --` (197 passed, 0 failed, 0 ignored; ~57s observed wall time). Adapter/temp files removed.
- Source worktree `s-bbolt`, commit `290a7cd1` + fix `c837be3`, merged into `rust-rewrite` at `98137bf`: gob fuzz PASS 600,30s/14.016.855/0 beda; fix mempertahankan direct-open file `AGH_STATS_DB` sekaligus empat repage. Targeted `real_stats_db` PASS (5 unit fixture asli + 5 per page-size 4096/8192/16384/65536; 0,27s); oracle package compile-only (`no test files`). W2 re-review PASS; workspace/fmt/clippy/aarch64 and 68 Go tests were reported passing on source commit. `cargo test --workspace` on integrated `rust-rewrite` is pending because W2 raw DNSProxy fuzz is active.
- Worktree `s2-urlfilter`, `fc88ab46` plus uncommitted review follow-up: the prior corpus includes exact DNS cases, GitHub boundary, 8 ParseClients spellings, and DNS-visible ParseCTags cases. Prior final fuzz PASS 600.005001062s/5,848 fixed/3,743,328 generated/0 diff; latest added 16 direct badfilter pairs plus two quoted-empty client inputs, corrected map count, and fixed oracle PASS 5,866/0. Updated 600s fuzz is running; Go test/vet, all-target, fmt/clippy/aarch64 passed on the review follow-up. Solo crate-only release measurement command: `rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/urlfilter-memory-100k cargo run --release --manifest-path /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/Cargo.toml -p agh-urlfilter --example measure -- 100000`. Output: baseline 2,720 KiB, indexed 17,824 KiB, warmed 17,888 KiB, 155.32 bytes/rule, cold 330.1 ns, hit 334.8 ns, miss 336.1 ns. Read-only source review found no matcher/order/badfilter/rewrite/regex mismatch. Follow-up adds the 16 direct `TestNetworkRule_negatesBadfilter` pairs and two quoted-empty `$client` cases, corrects the map, and the fixed oracle now passes 5,866 inputs/0 diff. Final 600s fuzz on the updated corpus is running. Full application performance benchmark remains open.
- Worktree `s3-dnsproxy`, commit `6f16077d`: `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-dnsproxy --test oracle -- --nocapture` lulus 601,66s, 15.865 scripts, 0 differences (seed `2026122601`, random phase 600s). Repro pendek 10s lulus 277 scripts/0 beda setelah perbaikan UDP/TCP ephemeral pair race dan barrier semua query mode parallel. Tes 10 behaviour + 92 oracle scripts dilaporkan lulus. Gate dan review independen belum selesai; belum merge.
- DNSproxy earlier commit `856af40f` fixed the parallel upstream counter snapshot; isolated oracle (92 scripts/0 diff), fmt, clippy, all-target and aarch64 passed. Latest follow-up `bfaa0c91` closes DNS64 cases and has W1 review PASS; latest fuzz evidence and the RootlessKit restriction are recorded above. Workspace suite remains to be rerun after merge.
- Harness `harness` `143119c0`: `rtk go test -count=1 ./rust/oracle/dnsdiff` menghasilkan “Go test: No tests found” (hanya compile). Uji upstream dari cwd `/home/atomic/go/pkg/mod/github.com/!adguard!team/dnsproxy@v0.87.1`: `rtk go test ./internal/fastip -run TestFastestAddr_ExchangeFastest -count=1` lulus 4 tes. Tes Go upstream memilih port ping dinamis tinggi lewat test-only `SetPingPorts`. Aplikasi Go sendiri meng-hardcode TCP probe 80/443, jadi harness integrasi tidak mencoba probe positif multi-kandidat agar tetap mematuhi larangan port <1024. `fastest-addr` Go-Go yang ada tetap 0 beda pada jalur satu kandidat; probe integrasi multi-kandidat berstatus BLOCKED oleh batas ini.

## Keputusan terbuka

- `fastest-addr` pada harness memilih satu kandidat yang bisa digunakan dari dua respons upstream. Tes upstream Go pada port dinamis tinggi lulus, tetapi aplikasi Go meng-hardcode ping TCP pada 80/443. Probe integrasi positif multi-kandidat tetap BLOCKED oleh larangan port <1024; jangan ubah implementasi Go atau tes agar tampak lulus.
- Kesetaraan cipher CBC dari `override_tls_ciphers` menunggu keputusan ADR-018.
- Perubahan pembuatan skrip layanan untuk menangani argumen shell menunggu keputusan pengguna.

## Snapshot yang belum tergabung

| Worktree | Commit lokal | Pekerjaan utama yang masih tertunda |
|---|---|---|
| `s-bbolt` | `290a7cd1` + `c837be3` → merge `98137bf` | Fix P2 + targeted `real_stats_db` PASS; W2 independent re-review PASS; integrated fmt/clippy/aarch64 and workspace PASS via native namespace adapter. |
| `s2-urlfilter` | `36f6c944` + `1e65f144` + `141ef665` + `03b80c71` + `fc88ab46` | 96-row Go audit, exact DNS cases, Go/Rust gates and final 600s fuzz PASS; independent review and per-rule memory benchmark pending. |
| `s3-dnsproxy` | `856af40f` + `bfaa0c91` | DNS64 P2 fixed cases, 15,930-script 600s fuzz, fmt/clippy/aarch64 PASS; W1 review PASS. |
| `s5-dnscrypt` | `e03c399f` + `b05f5de6` + `e8445d06` + `3601be01` + `7e74ea79` | Go map, all-target/fmt/clippy/aarch64, final 600s parser fuzz, W1 review and no-skip workspace via native adapter PASS. RootlessKit uid_map still fails directly; coordinator owns Cargo.lock reconciliation before merge. |
| `prep-config` | `63d3d6d6` + `caa086ca` + `464e54d0` + `f659f3fe` | 66-row map; current schemas 0–34 direct migration with payload comparison; 19 focused cases; seven Go packages + vet PASS. Five rows are partial, plus `aghnet` interface/hosts and `home.configFilePath` gaps. Rust parity not implemented. |
| `prep-runtime` | `a8d63bbf` + `4b92f01c` | Eleven Go packages + vet PASS; W3 audit found absent test map and major cases missing across scopes 7–10; Go oracle follow-up needed before Rust ports. |
| `prep-dhcp` | `9e36a917` | Go oracle matrix/route/config plus test mapping lulus (660 tests/3 packages, vet). Rust parity dan smoke test veth masih perlu. |
| `harness` | `143119c0` | Go oracle package compiles (`go test` reports no tests). Upstream fastip Go tests pass on dynamic high ports; integration positive multi-candidate probe is BLOCKED because Go pins probes to 80/443 and those ports are prohibited. Existing Go-Go scenario remains single-candidate. |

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

Urutan pekerjaan berikutnya dan pembagian tiga subagen ada di [PROMPT-LANJUT.md](PROMPT-LANJUT.md).
