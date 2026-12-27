# Serah terima

Diperbarui setelah checkpoint root `dd9f4b08` dan permintaan handoff pengguna. Semua subagent dan job tugas sudah berhenti; worktree utama bersih sebelum pembaruan dokumen ini. Baseline `cargo test --workspace` lulus 236 tes/1 ignored tanpa skip memakai adapter native `unshare -Urnm`; pemanggilan langsung gagal hanya pada setup `rootlesskit` host (`uid_map: Operation not permitted`). `features.py` tetap 0/447. Cabang DHCP oracle terbaru `7c90edba`; prep-runtime terbaru `3e1f09c3`.
Prompt penerus terbaru: [PROMPT-LANJUT-NEXT.md](PROMPT-LANJUT-NEXT.md). `PROMPT-LANJUT.md` adalah snapshot lama yang tidak lagi jadi sumber posisi. Pengguna meminta maksimal **3 subagent aktif** di luar koordinator. Jangan membuat worktree baru atau mengulang Fase 0. Jaga beban build/fuzz di RAM host 12 GB; benchmark hanya saat tidak ada tugas build/fuzz lain. Aturan proyek lengkap ada di `../../PROMPT.md` dan bukti ada di [REPORT.md](REPORT.md).

## Posisi

Branch `rust-rewrite`. Tidak ada push.

| Scope | Crate | Status |
|---|---|---|
| 0 | harness dan ADR | selesai; `dnsdiff` Go lawan Go 0 beda di 12 skenario, `bin/agh-mut` ketahuan (238 beda, butuh ~60 s) |
| 1 | `agh-base`, `agh-json`, `agh-os` | selesai, direview, tergabung |
| 1b | `agh-dnsmsg` | selesai, direview, tergabung |
| 11 | `agh-sys` | selesai, direview, tergabung |
| 3b | `agh-bbolt` | Sumber `s-bbolt` `c837be3` tergabung di merge `98137bf`. P2 direct-open fixture + empat repage ditutup; targeted `real_stats_db` lulus. Gob fuzz 600,30s/14.016.855/0 beda; re-review fix independen PASS. Setelah merge, fmt/clippy/aarch64 PASS; workspace PASS 197/1 ignored/27 suites/62,05s dengan adapter native namespace. |
| 2 | `agh-urlfilter` | Merged at `f92719c7` from `s2-urlfilter` `0629ceb4`. Go map covers 96 upstream tests; exact follow-up has 5,866 fixed/0 diff, final fuzz 600.011s/3,752,928 generated/0 diff, all-target/fmt/clippy/aarch64 PASS. Independent source review found no matcher/order/badfilter/rewrite/regex mismatch. Integrated workspace 201 passed/1 ignored via native adapter, no skip. Per-rule release memory 155.32 bytes/rule; full application benchmark remains open. Direct RootlessKit uid_map blocked.
| 3 | `agh-dnsproxy` | Merged at `ab479c28` from `s3-dnsproxy` `bfaa0c91`; closes P2 with SOA TTL, CNAME synthesis, excluded AAAA, and PTR local/global cases. Focused oracle, 11 all-target tests, fmt/clippy/aarch64, 600s fuzz (601.64s/15,930/0 diff), and W1 review PASS. Integrated workspace 212 passed/1 ignored via native adapter without skip; direct RootlessKit uid_map blocked. Solo benchmark remains open. |
| 5 (DNSCrypt) | `agh-dnscrypt` | Merged at `06c791a8` from `s5-dnscrypt` `7e74ea79`; `3601be01` stops post-connect retry. All-target (22 unit + 2 oracle/100,472 generated/0 diff), fmt, clippy, aarch64, final fuzz (600.42s/28,943,698/0 diff; seed 1879181995), and W1 review PASS. Integrated workspace 236 passed/1 ignored via native adapter with no skip; direct RootlessKit uid_map fails on host. Go map `e8445d06`: 56 tests/7 packages + vet PASS; 27 rows (19 mapped, 7 partial, 1 N/A). Cargo.lock was reconciled and included in the merge. |
| Persiapan | harness, config, DHCP, runtime | Cabang lokal dan bersih: `harness` `f8e8d5eb` (Go-Go fastest-addr/aged-data 0 diff/transient/loss pada 1.600 query; 3/447 fitur; positif multi-kandidat tetap BLOCKED oleh probe Go port 80/443); `prep-config` `ae8c0bb9` (66-row map, skema 0–34, fokus migrasi/QUIC/TLS/IP; tujuh paket Go + vet PASS; tiga seam package-private/API masih terbuka); `prep-dhcp` `7c90edba` (opsi respons Rapid Commit dan INIT-REBOOT sekarang dibandingkan penuh; test/vet/gofmt PASS; partial 82, 85, 96–101, 112–113, 118 masih ada); `prep-runtime` `3e1f09c3` (167 nama; timeout deterministic dan test race yang di-skip dicatat benar; paket Go/vet/gofmt PASS; trace sembilan tahap, HTTPS/SVCB, fuzz/partial tetap terbuka). Audit independen final config/harness dan re-review runtime sesudah fix belum tercatat. Tidak ada klaim parity Rust pada cabang prep. |
| M1, 4 sampai 10, 12, 13 | - | Implementasi setelah pekerjaan Gelombang 1 masih terbuka. `agh-slice` belum ada; M1 benchmark mencakup UDP/TCP/DoT/DoH, jadi jangan menganggap cukup hanya karena core `agh-dnsproxy` UDP/TCP tersedia. |

`FEATURES.md`: 0 dari 447 baris ditandai di `features.done`. Pengisian harus mengikuti bukti test per fitur, bukan hasil crate umum.

## Yang belum terbukti

- `agh-bbolt`: commit `c837be3` menutup P2 direct-open fixture; W2 re-review PASS; tergabung pada `98137bf`. Gob fuzz/gates dari `290a7cd1` plus targeted fix test pass. Integrated fmt/clippy/aarch64 PASS; workspace PASS via native namespace adapter. Direct RootlessKit setup stays blocked by uid_map and was not skipped in the adapted run.
- `agh-urlfilter`: source merged at `f92719c7` (branch `0629ceb4`): exact boundary/tag/client/badfilter cases; Go suites/vet, fixed oracle 5,866/0, all-target, fmt/clippy/aarch64 PASS; final fuzz 600.011494471s/3,752,928 generated/0 diff. W1 source review PASS. Integrated workspace 201 passed/1 ignored via native `unshare -Urnm` adapter without skip; direct RootlessKit uid_map fails. Per-rule release memory is 155.32 bytes/rule; full app benchmark remains open.
- `agh-dnsproxy`: commit `bfaa0c91` merged as `ab479c28`; P2 focused cases for SOA TTL, CNAME chain, excluded AAAA, PTR local/global. Raw fuzz PASS 601.64s/15,930 scripts/0 diff; 11 all-target tests, fmt/clippy/aarch64 PASS; W1 review PASS. Integrated workspace 212 passed/1 ignored via native adapter without skip. Direct RootlessKit uid_map blocked; solo benchmark remains open.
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
