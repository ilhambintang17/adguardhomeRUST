# Bukti penerimaan rewrite Rust

Snapshot historis saat pengguna meminta stop pada 2026-12-27 WIB; bukti baru dari resume dicatat di bagian bawah. Bukti berasal dari branch `rust-rewrite` atau commit worktree yang disebutkan. Hasil Go lawan Go menguji harness. Bukti itu belum masuk hitungan paritas binary Rust.

## Kebenaran dan integrasi

| Syarat | Bukti saat ini |
|---|---|
| [ ] Semua baris fitur lulus | `python3 rust/tools/features.py` menghasilkan **0/447**. Scope awal memberi bukti tingkat crate. |
| [ ] Padanan tes Go lengkap | Tes crate awal tersedia. Daftar padanan dan pengecualian semua scope belum lengkap. |
| [ ] ≥1 juta query, 0 beda, semua protokol | Binary Rust lengkap belum tersedia. Pada `harness` `143119c0`, uji Go lawan Go untuk `fastest-addr` dan `aged-data` mencatat 0 perbedaan tetap dan 0 paket hilang di tiap sisi. `aged-data` mencatat satu selisih TTL sementara. |
| [ ] App replay 100%, gate, installdiff, authdiff | Hasil Rust lengkap belum tersedia. |
| [ ] Migrasi semua skema dan data dua arah | `prep-config` step fixtures cover 0→1 through 34→35, but W1 audit found the direct migration loop labeled v1..v34 only covers current schemas 0..33, omits current schema 34, and checks only final `schema_version` rather than payload parity. Missing test map and other Go edge cases are under correction. `s-bbolt` has five Go-written stats units read by Rust and checked after Go reads Rust writes. Full config/storage parity remains open. |
| [ ] Playwright dengan frontend asli | Belum dijalankan pada Rust. |
| [ ] DHCPv4/v6 di namespace | `prep-dhcp` `9e36a917` menambah oracle Go v4/v6 untuk NAK/renew/release/decline/relay/options, DHCPv6 advertise/request/confirm/info/renew/rebind/release/decline/options, config/legacy validation, route validation/static CRUD, dan `GO-TEST-MAP.md`. `go test` 660 passed/3 packages + `go vet` lulus. Rust parity dan tes veth belum ada; `rootlesskit unshare -nm` tetap gagal menulis `uid_map`, jadi namespace belum terbukti. |
| [ ] Fuzz 1 jam per parser | Fuzz 600 detik `agh-base` lulus (21 tetap, 29.987.400 acak, 0 beda, `seed 2026122601`). Fuzz `agh-bbolt --test db scripts_same_as_go` lulus (567 file, 1.203.595 baris skrip, seed `2026122601`, 0 beda, 602,19s). Bbolt commit `290a7cd1` melaporkan gob fuzz 600,30s/14.016.855/0 beda; P2 direct-open fix `c837be3` lulus targeted test dan W2 re-review PASS. `agh-urlfilter` exact regressions commit `141ef665` changed corpus after last fuzz; final 600s queued. `agh-dnsproxy` DNS64 follow-up fuzz passed 601,62s/0 diff but script count not retained by RTK; raw-output rerun queued. `agh-os` (600s terhenti) and `agh-sys` 600s menunggu. Fuzz 1 jam per parser belum dilakukan. |
| [ ] Soak 2 jam | Belum dijalankan. |
| [ ] fmt, clippy, test, deny, audit dan aarch64 | Di `rust-rewrite` `b12e2b28` pada sesi 2026-12-27: `cargo test --workspace` lolos 173 tes (23 suite, 46,52s), dan `agh-sys --test service` (`services_same_as_go`) lolos 140 acak, 0 beda (`rootlesskit unshare -nm true` exit 0). Blocker lama `NoNewPrivs=1` tidak terjadi di sesi ini, Docker socket lokal tetap tidak tersedia. `deny`, `audit`, dan gate gabungan akhir belum dijalankan. |
| [ ] Binary mandiri | Binary Rust lengkap belum tersedia. |

## Performa

Angka historis Go ada di [BASELINE.md](BASELINE.md). Perbandingan berikut membutuhkan build Rust, minimal lima putaran bergantian, dan pemisahan inti CPU dengan `taskset`.

| Ukuran | Go pada sesi pembanding | Rust pada sesi pembanding |
|---|---|---|
| p50 dan p99 semua skenario | Belum diukur | Belum diukur |
| QPS cache hit dan blokir | Belum diukur | Belum diukur |
| RSS idle | Belum diukur | Belum diukur |
| RSS sesudah 100.000 domain diblokir | Belum diukur | Belum diukur |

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
- W1 read-only config audit at `prep-config` `caa086ca`: same 7-package Go tests + vet pass, but `rust/oracle/config/GO-TEST-MAP.md` is absent. Step fixtures cover all adjacent transitions 0→1…34→35; direct migration test currently loops fixtures `v1..v34` representing current schemas 0..33 and omits current schema 34, and checks only `schema_version`, not payload parity. Other gaps: invalid IP/MAC and malformed/lower-target migration errors, DoH routes, invalid/no-IP certificate cases, session expiry/DB and config path behavior. W1 is adding the mapping and closing Go-oracle cases.
- Go oracle runtime audit `prep-runtime` commit `4b92f01c`: `rtk proxy env TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/prep-runtime/rust/target/oracle-runtime-audit-tmp go test -count=1 ./rust/oracle/runtime ./internal/filtering/... ./internal/client ./internal/whois ./internal/querylog ./internal/stats ./internal/dnsforward` → 11 packages PASS; matching `go vet` exit 0/no diagnostics. TMPDIR removed. HANDOFF lists unrepresented Go cases, fuzz/bench/platform exclusions; no Rust parity claimed.
- Worktree `prep-dhcp`, commit `9e36a917`: `TMPDIR="$PWD/rust/target/dhcp-tmp-final2" rtk go test -count=1 ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` → 660 passed in 3 packages; `rtk go vet ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc` lulus. Temp dir dihapus. Oracle route/frame/config mapping ini masih persiapan Go, bukan bukti implementasi Rust.
- Review urlfilter `36f6c944` read-only: tidak menemukan source mismatch/security defect pada paths yang diperiksa (pola `/*`, index/order, regex/flags/casefold, badfilter, DNS rewrite). Audit commit `1e65f144` menambahkan `rust/oracle/urlfilter/GO-TEST-MAP.md` dengan 96 nama Go Test/Fuzz (29 urlfilter + 58 rules + 9 filterlist), mapped/partial/not-applicable status dan alasan. `TMPDIR="$PWD/rust/target/urlfilter-audit-tmp" rtk proxy go test -count=1 github.com/AdguardTeam/urlfilter github.com/AdguardTeam/urlfilter/rules github.com/AdguardTeam/urlfilter/filterlist` → PASS: urlfilter 0,008s; rules 0,008s; filterlist 0,047s. Beberapa baris masih partial/exceptions dan harus ditinjau terhadap syarat, per-rule memory measurement belum ada.
- Review DNSProxy `856af40f` found no source mismatch on routes, DNS64 code, cache/pending or ID handling; P2 coverage gap was closed by `bfaa0c91` fixed SOA TTL, CNAME, excluded AAAA and PTR cases. W1 independent review of follow-up PASS: cases map to Go `dns64_test.go:274-420`; oracle compares raw reply wire plus all four upstream counters. No review test rerun; W2 raw fuzz evidence is below.
- DNSCrypt `e03c399f` introduced certificate/framing/packet/client/server and proved Go↔Rust interop over UDP/TCP for both constructions. Follow-up `b05f5de6` adds 2s first-frame and 8s idle TCP deadlines and wraps host lookup/connect/exchange in the configured timeout; all-target tests PASS (21 unit + 2 oracle, 98.476 generated cases, 0 differences), fmt/clippy/aarch64 PASS. Go test audit commit `e8445d06` maps 27 upstream tests: 19 mapped, 7 partial and 1 not applicable; `go test ./...` passed 56 tests/7 packages and `go vet ./...` passed. `TestClient_DialContext` remains partial: Rust `exchange_plain_any` retries other addresses after any exchange error, whereas pinned miekg/dns `Client.ExchangeContext` dials once then exchanges once. Only resolve/dial failures should try candidates. Fix/local regression, final 600s fuzz and W1 re-review remain.
- Source worktree `s-bbolt`, commit `290a7cd1` + fix `c837be3`, merged into `rust-rewrite` at `98137bf`: gob fuzz PASS 600,30s/14.016.855/0 beda; fix mempertahankan direct-open file `AGH_STATS_DB` sekaligus empat repage. Targeted `real_stats_db` PASS (5 unit fixture asli + 5 per page-size 4096/8192/16384/65536; 0,27s); oracle package compile-only (`no test files`). W2 re-review PASS; workspace/fmt/clippy/aarch64 and 68 Go tests were reported passing on source commit. `cargo test --workspace` on integrated `rust-rewrite` is pending because W2 raw DNSProxy fuzz is active.
- Worktree `s2-urlfilter`, implementation `36f6c944`, map `1e65f144`, exact-case commit `141ef665`: latest 600s fuzz (5.837 fixed/3.625.536 generated/0 diff) predates the five exact inputs added for `TestEmptyNetworkEngine`, whitelist, important, IP, and agh1950. Go test/vet for the three package suites pass after additions. The final corpus 600s rerun and crate gates are pending; prior crate gates passed, workspace only failed at rootlesskit uid_map. Per-rule memory measurement and review of web/API exceptions remain.
- Worktree `s3-dnsproxy`, commit `6f16077d`: `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-dnsproxy --test oracle -- --nocapture` lulus 601,66s, 15.865 scripts, 0 differences (seed `2026122601`, random phase 600s). Repro pendek 10s lulus 277 scripts/0 beda setelah perbaikan UDP/TCP ephemeral pair race dan barrier semua query mode parallel. Tes 10 behaviour + 92 oracle scripts dilaporkan lulus. Gate dan review independen belum selesai; belum merge.
- DNSproxy follow-up `856af40f` memperbaiki snapshot counter oracle Go yang terlalu awal pada upstream mode `parallel`: isolated `cargo test -p agh-dnsproxy --test oracle plain_proxy_go -- --exact --nocapture` → 92 scripts, 0 beda. `cargo fmt --check`, workspace clippy `-D warnings`, `cargo test -p agh-dnsproxy --all-targets` (10 behaviour + oracle), dan aarch64 check lulus. `cargo test --workspace` melewati seluruh tes DNSProxy lalu gagal hanya di `agh-sys::services_same_as_go` karena `rootlesskit/newuidmap` `Operation not permitted`; tidak ada skip. Reviewer independen masih antre.
- Harness `harness` `143119c0`: `rtk go test -count=1 ./rust/oracle/dnsdiff` menghasilkan “Go test: No tests found” (hanya compile). Uji upstream dari cwd `/home/atomic/go/pkg/mod/github.com/!adguard!team/dnsproxy@v0.87.1`: `rtk go test ./internal/fastip -run TestFastestAddr_ExchangeFastest -count=1` lulus 4 tes. Tes Go upstream memilih port ping dinamis tinggi lewat test-only `SetPingPorts`. Aplikasi Go sendiri meng-hardcode TCP probe 80/443, jadi harness integrasi tidak mencoba probe positif multi-kandidat agar tetap mematuhi larangan port <1024. `fastest-addr` Go-Go yang ada tetap 0 beda pada jalur satu kandidat; probe integrasi multi-kandidat berstatus BLOCKED oleh batas ini.

## Keputusan terbuka

- `fastest-addr` pada harness memilih satu kandidat yang bisa digunakan dari dua respons upstream. Tes upstream Go pada port dinamis tinggi lulus, tetapi aplikasi Go meng-hardcode ping TCP pada 80/443. Probe integrasi positif multi-kandidat tetap BLOCKED oleh larangan port <1024; jangan ubah implementasi Go atau tes agar tampak lulus.
- Kesetaraan cipher CBC dari `override_tls_ciphers` menunggu keputusan ADR-018.
- Perubahan pembuatan skrip layanan untuk menangani argumen shell menunggu keputusan pengguna.

## Snapshot yang belum tergabung

| Worktree | Commit lokal | Pekerjaan utama yang masih tertunda |
|---|---|---|
| `s-bbolt` | `290a7cd1` + `c837be3` → merge `98137bf` | Fix P2 + targeted `real_stats_db` PASS; W2 independent re-review PASS; integrated fmt/clippy/aarch64 and workspace PASS via native namespace adapter. |
| `s2-urlfilter` | `36f6c944` + `1e65f144` + `141ef665` + `03b80c71` | 96-row Go map, exact regressions and Go suites PASS; five exact DNS cases added after last fuzz, so final fuzz 600s pending. Prior review found no source mismatch; web/API exceptions and per-rule memory require review/measurement. |
| `s3-dnsproxy` | `856af40f` + `bfaa0c91` | DNS64 P2 fixed cases, 15,930-script 600s fuzz, fmt/clippy/aarch64 PASS; W1 review PASS. |
| `s5-dnscrypt` | `e03c399f` + `b05f5de6` + `e8445d06` | Deadlines/timeouts and local tests PASS; Go map 19 mapped/7 partial/1 N-A. Broader post-connect candidate retry remains; final 600s fuzz and W1 re-review pending. |
| `prep-config` | `63d3d6d6` + `caa086ca` | Seven Go packages + vet PASS; W1 found missing GO-TEST-MAP, direct current-schema-34 gap, payload parity and edge cases; Go oracle follow-up underway. Rust parity not implemented. |
| `prep-runtime` | `a8d63bbf` + `4b92f01c` | Eleven Go packages + vet PASS; HANDOFF records oracle mappings/unrepresented cases. Rust parity not implemented. |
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
- DNSCrypt source commit `e03c399f` passed parser fuzz 600.40s/29,148,428 generated/0 differences (seed `1879181995`) before review changes. Follow-up `b05f5de6` fixes TCP deadlines and includes host lookup in timeout; all-target tests pass 21 unit + 2 oracle with 98,476 differential cases/0 differences; fmt, clippy and aarch64 pass. Go audit `e8445d06` passed 56 tests/7 packages + vet and maps 27 upstream tests (19 mapped/7 partial/1 N-A). It confirms post-connect exchange errors must not trigger candidate fallback. Fix, final parser fuzz and W1 re-review remain.

Urutan pekerjaan berikutnya dan pembagian tiga subagen ada di [PROMPT-LANJUT.md](PROMPT-LANJUT.md).
