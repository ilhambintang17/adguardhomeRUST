# Serah terima

Diperbarui pada resume ini. Maksimal tiga subagen aktif: W1 menutup URLFilter test-map/oracle gaps dan akan mengulang fuzz 600 detik; W2 menulis oracle Go scope 7–10 tanpa kompilasi Rust; W3 sekarang menutup Go-only config gaps. H1 branch `harness` `f8e8d5eb` punya 3/447 feature rows dengan bukti; tidak mengubah `dnsdiff`, dan positive multi-candidate `fastest-addr` tetap BLOCKED oleh aplikasi Go yang meng-hardcode port 80/443. DNSCrypt final fuzz/review/gates/workspace selesai di commit `7e74ea79`. `agh-bbolt` tergabung di `98137bf`; fmt/clippy/aarch64 PASS dan workspace PASS dengan native `unshare -Urnm` adapter (197 passed, 1 ignored, 27 suites, 62,05s). RootlessKit langsung tetap gagal uid_map.
Prompt penerus terbaru: [PROMPT-LANJUT.md](PROMPT-LANJUT.md). Pengguna meminta maksimal **3 subagen aktif** di luar koordinator. Jaga batas build/fuzz agar host RAM 12 GB tidak thrash; benchmark hanya saat semua pekerjaan build/fuzz berhenti. Aturan penuh ada di `../../PROMPT.md` dan bukti ada di [REPORT.md](REPORT.md).

## Posisi

Branch `rust-rewrite`. Tidak ada push.

| Scope | Crate | Status |
|---|---|---|
| 0 | harness dan ADR | selesai; `dnsdiff` Go lawan Go 0 beda di 12 skenario, `bin/agh-mut` ketahuan (238 beda, butuh ~60 s) |
| 1 | `agh-base`, `agh-json`, `agh-os` | selesai, direview, tergabung |
| 1b | `agh-dnsmsg` | selesai, direview, tergabung |
| 11 | `agh-sys` | selesai, direview, tergabung |
| 3b | `agh-bbolt` | Sumber `s-bbolt` `c837be3` tergabung di merge `98137bf`. P2 direct-open fixture + empat repage ditutup; targeted `real_stats_db` lulus. Gob fuzz 600,30s/14.016.855/0 beda; re-review fix independen PASS. Setelah merge, fmt/clippy/aarch64 PASS; workspace PASS 197/1 ignored/27 suites/62,05s dengan adapter native namespace. |
| 2 | `agh-urlfilter` | `s2-urlfilter` commit `fc88ab46` adds exact GitHub-boundary, DNS-visible tag/client cases; Go 96-test map updated. Go test/vet, all-target, fmt/clippy/aarch64 PASS. Independent source review found no matcher/order/badfilter/rewrite/regex mismatch. Follow-up adds all 16 `TestNetworkRule_negatesBadfilter` pairs and two quoted-empty client cases, corrects map count and fixed oracle passes 5,866 inputs/0 diff; final 600s fuzz is running on this updated corpus. Per-rule release memory is 155.32 bytes/rule; full application performance benchmark remains open. Direct RootlessKit workspace needs the documented native adapter.
| 3 | `agh-dnsproxy` | `s3-dnsproxy` commit `bfaa0c91` menutup review P2 dengan fixed cases SOA TTL, CNAME synthesis, excluded AAAA dan PTR local/global. Focused oracle, 11 all-target tests, fmt/clippy/aarch64 PASS; raw fuzz PASS 601,64s/15.930 scripts/0 beda. W1 review PASS; merge dan benchmark solo menunggu. |
| 5 (DNSCrypt) | `agh-dnscrypt` | `s5-dnscrypt` `3601be01` fixes post-connect retry; final evidence commit `7e74ea79`. All-target (22 unit + 2 oracle/100,472 generated/0 diff), fmt, clippy, aarch64, final fuzz (600.42s/28,943,698/0 diff; seed 1879181995), and W1 review PASS. Workspace test PASS 197/0 failed/0 ignored with temporary native namespace adapter; direct RootlessKit uid_map failed on host. Go map `e8445d06`: 56 tests/7 packages + vet PASS; 27 rows (19 mapped, 7 partial, 1 N/A). Only coordinator-owned Cargo.lock reconciliation remains before ordered merge. |
| Persiapan | harness, config, DHCP, runtime | `harness` `143119c0` + `f8e8d5eb` (Go-Go `fastest-addr`/`aged-data` 0 diffs; 3/447 fitur diberi bukti, belum merge; positive multi-candidate masih BLOCKED); `prep-config` `464e54d0` + map correction `f659f3fe` (66-row Go map, direct schemas 0–34 plus full payload comparison, 19 focused cases; 7 Go packages + vet PASS; five mapped rows now explicitly partial where fixture variants are absent; `aghnet` interface/hosts and unexported `home.configFilePath` remain gaps); `prep-runtime` `4b92f01c` + Go follow-up `0d76fa46` (five scope maps cover 167 Go Test/Fuzz names: filtering 54, client 26, querylog 20, stats 10, dnsforward 57; fixed corpora/assertions added; Go package suite/vet PASS, gofmt clean). Exact nine-stage ServeDNS trace, upstream HTTPS/SVCB hint filtering, parser fuzz and per-map PARTIAL rows remain open; no Rust parity claimed.; `prep-dhcp` `9e36a917` (660 Go tests/3 packages + vet PASS). Oracle branches still need review/integration; Rust parity, DHCP veth protocol tests and residual Go cases remain open. |
| M1, 4 sampai 10, 12, 13 | - | Implementasi setelah pekerjaan Gelombang 1 masih terbuka. |

`FEATURES.md`: 0 dari 447 baris ditandai di `features.done`. Pengisian harus mengikuti bukti test per fitur, bukan hasil crate umum.

## Yang belum terbukti

- `agh-bbolt`: commit `c837be3` menutup P2 direct-open fixture; W2 re-review PASS; tergabung pada `98137bf`. Gob fuzz/gates dari `290a7cd1` plus targeted fix test pass. Integrated fmt/clippy/aarch64 PASS; workspace PASS via native namespace adapter. Direct RootlessKit setup stays blocked by uid_map and was not skipped in the adapted run.
- `agh-urlfilter`: `fc88ab46` plus review follow-up adds GitHub boundary, tag/client and exact badfilter/client-empty cases. Fixed oracle passes 5,866/0; Go suites/vet, all-target, fmt/clippy/aarch64 PASS. Source review PASS; final updated 600s fuzz running. Per-rule release memory is 155.32 bytes/rule; full app benchmark remains open. Direct RootlessKit uid_map fails; workspace passed with native adapter.
- `agh-dnsproxy`: follow-up commit `bfaa0c91` menutup P2 dengan focused tests SOA TTL, CNAME chain, excluded AAAA, PTR local/global. Raw fuzz final PASS 601,64s/15.930 scripts/0 beda; 11 all-target tests, fmt/clippy/aarch64 PASS. W1 independent review PASS; benchmark solo masih perlu.
- Fuzz 600 s `agh-base` terbukti lulus dengan zero diff, 21 kasus tetap dan 29.987.400 acak (`seed 2026122601`). `agh-os` dan `agh-sys` 600s fuzz masih dalam antrean setelah `rust-rewrite` stabil.
- Snapshot lebih lama `b12e2b28` dan `d053842d` di bawah ini adalah riwayat diagnostik; bukti integrasi terkini ada pada commit bbolt `98137bf` dan adapter native yang dijelaskan di `REPORT.md`. Jangan gunakan angka historis tersebut sebagai hasil terkini.
- Pada resume awal, `rootlesskit` gagal menulis `uid_map`. Sesudahnya, workspace terintegrasi lulus tanpa skip menggunakan adapter native `unshare -Urnm`; bukti lengkap ada di `REPORT.md`. Direct RootlessKit tetap terblokir oleh host ini.
- `agh-json` tes `location_local_tz_env` pernah gagal sekali; tidak muncul lagi dalam 23 run. Dugaan (belum terbukti): proses anak menimpa biner oracle induk. Path sudah unik per proses.

## Keputusan yang menunggu pengguna

- Skrip service buatan versi Go (dan port-nya) menjalankan `$(...)` atau backtick dari argumen sebagai root, dan path berkutip bisa lolos. Port dibuat sama. Memperketat berarti beda perilaku, jadi butuh persetujuan.
- Cipher CBC di `override_tls_ciphers` (ADR-018): tanyakan sebelum scope 5 mengubah perilaku.

## Utang harness

- `fastest-addr` dan `aged-data` di branch `harness` lulus pembanding Go lawan Go dengan 0 perbedaan tetap. Go-Go `fastest-addr` sengaja hanya memberi satu kandidat yang bisa diping; integrasi Go meng-hardcode TCP probe 80/443. Paket upstream Go `internal/fastip` punya tes multi-kandidat dengan port dinamis tinggi dan lulus, tetapi tes integrasi positif tidak dijalankan karena aturan melarang port <1024. `safebrowsing`/`parental` dan `ipset` masih terbuka.
- M1: bandingkan juga dengan `bin/goslice`, bukan hanya Go penuh.

## Lingkungan

- `export RUSTUP_TOOLCHAIN=1.97`. RAM 12 GB: 3 penulis plus reviewer sudah memakai 2,6 GB swap. Maksimal 4 penulis Rust bersamaan dengan `CARGO_BUILD_JOBS=2`.
- `rootlesskit unshare -nm` gagal saat resume karena `newuidmap`/uid_map. Native `unshare -Urnm` bisa membuat namespace dan veth di namespace ephemeral (verified), tapi belum menjalankan tes DHCP/protokol; ulangi test setelah merge. Jangan pakai skip dan jangan anggap veth dasar sebagai parity.
- Oracle pernah menghabiskan inode `/tmp`; setiap tes harus membersihkan direktori sementaranya.
- Jangan jalankan binary Go dengan `--update`, `POST /control/update`, `autofix`, atau `set_static_ip`.

## Perintah

Dari akar `adguardhome-rs/`:

```bash
export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2
(cd rust && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace)
P=github.com/AdguardTeam/AdGuardHome/internal/version
go build -trimpath -ldflags "-s -w -X $P.version=v0.108.0-rs.0 -X $P.channel=development -X $P.committime=1766600000" -o bin/agh-go .
go build -o bin/dnsdiff ./rust/oracle/dnsdiff
go build -o bin/goslice ./rust/oracle/goslice
go build -o bin/ageddata ./rust/oracle/ageddata
bin/dnsdiff -a bin/agh-go -b <binary> -n 8000 -par 6
python3 rust/oracle/authdiff.py bin/agh-go <binary>
python3 rust/oracle/netnsdiff.py bin/agh-go <binary>
python3 rust/oracle/installdiff.py bin/agh-go <binary>
rust-anything app replay . --build ./<binary>
python3 rust/bench/bench.py go=bin/agh-go goslice=bin/goslice rust=<binary> --lists both
```
