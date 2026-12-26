# Serah terima

Diperbarui: 2026-12-26, saat pengguna meminta stop sebelum batas pemakaian. Semua agen sudah berhenti, semua pekerjaan sudah di-commit lokal.
Prompt untuk melanjutkan: `../../PROMPT-LANJUT.md`. Aturan kerja lengkap: `../../PROMPT.md`.

## Posisi

Branch `rust-rewrite`. Tidak ada push.

| Scope | Crate | Status |
|---|---|---|
| 0 | harness dan ADR | selesai; `dnsdiff` Go lawan Go 0 beda di 12 skenario, `bin/agh-mut` ketahuan (238 beda, butuh ~60 s) |
| 1 | `agh-base`, `agh-json`, `agh-os` | selesai, direview, tergabung |
| 1b | `agh-dnsmsg` | selesai, direview, tergabung |
| 11 | `agh-sys` | selesai, direview, tergabung |
| 3b | `agh-bbolt` | **belum digabung.** `.worktrees/s-bbolt` (`aa89592f`, `wip:`). Perbaikan temuan review sudah ditulis, `cargo test` dan clippy crate lolos |
| 2 | `agh-urlfilter` | worktree `.worktrees/s2-urlfilter` dibuat, belum ada kode |
| 3 | `agh-dnsproxy` | worktree `.worktrees/s3-dnsproxy` dibuat, belum ada kode |
| M1, 4 sampai 10, 12, 13 | - | belum dimulai |

`FEATURES.md`: 0 dari 447 baris ditandai di `features.done`. Penandaan belum pernah dikerjakan.

## Yang belum terbukti

- `agh-bbolt`: fuzz 10 menit belum diulang sesudah perbaikan, review ulang belum ada. Temuan yang diperbaiki: gagal `fdatasync` sesudah menulis meta bisa merusak database, urutan fsync tanpa tes, merge menyisakan branch beranak satu, id halaman tidak dicek, overflow di `page.rs`, pengecekan tipe gob berulang.
- Fuzz 600 s belum diulang sesudah ubahan terakhir: `agh-base` (sort helper), `agh-os` (log menunggu), `agh-sys` (`InitService::run`).
- `agh-json` tes `location_local_tz_env` pernah gagal sekali; tidak muncul lagi dalam 23 run. Dugaan (belum terbukti): proses anak menimpa biner oracle induk. Path sudah unik per proses.

## Keputusan yang menunggu pengguna

- Skrip service buatan versi Go (dan port-nya) menjalankan `$(...)` atau backtick dari argumen sebagai root, dan path berkutip bisa lolos. Port dibuat sama. Memperketat berarti beda perilaku, jadi butuh persetujuan.
- Cipher CBC di `override_tls_ciphers` (ADR-018): tanyakan sebelum scope 5 mengubah perilaku.

## Utang harness

- `fastest_addr` di `dnsdiff`, `safebrowsing`/`parental` (stub lokal, scope 7/10), `ipset` (namespace, scope 8).
- M1: bandingkan juga dengan `bin/goslice`, bukan hanya Go penuh.

## Lingkungan

- `export RUSTUP_TOOLCHAIN=1.97`. RAM 12 GB: 3 penulis plus reviewer sudah memakai 2,6 GB swap. Maksimal 4 penulis Rust bersamaan dengan `CARGO_BUILD_JOBS=2`.
- AppArmor memblokir `unshare -rnm`; pakai `rootlesskit unshare -nm`.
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
