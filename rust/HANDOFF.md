# Serah terima

Diperbarui 2026-12-27 saat pengguna meminta stop. Semua subagen dan job tugas dihentikan. Snapshot WIP ada di commit lokal pada worktree masing-masing.
Prompt penerus terbaru: [PROMPT-LANJUT.md](PROMPT-LANJUT.md). Gunakan maksimal tiga subagen. Aturan lengkap ada di `../../PROMPT.md` dan bukti terbaru di [REPORT.md](REPORT.md).

## Posisi

Branch `rust-rewrite`. Tidak ada push.

| Scope | Crate | Status |
|---|---|---|
| 0 | harness dan ADR | selesai; `dnsdiff` Go lawan Go 0 beda di 12 skenario, `bin/agh-mut` ketahuan (238 beda, butuh ~60 s) |
| 1 | `agh-base`, `agh-json`, `agh-os` | selesai, direview, tergabung |
| 1b | `agh-dnsmsg` | selesai, direview, tergabung |
| 11 | `agh-sys` | selesai, direview, tergabung |
| 3b | `agh-bbolt` | `s-bbolt` `dad33293` WIP. Kode terakhir `2734430f`. Perlu fuzz 600 detik ulang dan review independen. |
| 2 | `agh-urlfilter` | `s2-urlfilter` `a2b973c7` WIP. Port dan oracle tersedia. Masih ada selisih pada input acak regex. |
| 3 | `agh-dnsproxy` | `s3-dnsproxy` `b09cdea6` WIP. Port dasar dan oracle tersedia, snapshot terakhir belum diuji ulang. |
| 5 (DNSCrypt) | `agh-dnscrypt` | `s5-dnscrypt` `6a109702` WIP. Oracle Go, parser stamp dan tes Rust tersedia. Modul sertifikat, klien dan server belum ada. |
| Persiapan | harness, config, DHCP | `harness` `143119c0`, `prep-config` `5512bfed`, `prep-dhcp` `7a62e14a`. Urutan merge masih menunggu Gelombang 1. |
| Persiapan | runtime | Worktree `prep-runtime` dibuat pada `b12e2b28`; oracle dan spec masih kosong. |
| M1, 4 sampai 10, 12, 13 | - | Implementasi setelah pekerjaan Gelombang 1 masih terbuka. |

`FEATURES.md`: 0 dari 447 baris ditandai di `features.done`. Penandaan belum pernah dikerjakan.

## Yang belum terbukti

- Fuzz bbolt dihentikan saat stop dan keluar 143. Review independen ulang masih tertunda. Perbaikan WIP mencakup pemulihan sesudah kegagalan fsync, validasi halaman, dan guard ID transaksi.
- Fuzz 600 s `agh-base` terbukti lulus dengan zero diff, 21 kasus tetap dan 29.987.400 acak (`seed 2026122601`). `agh-os` dihentikan, `agh-sys` belum sempat dijalankan dalam antrean fuzz.
- Di `rust-rewrite` (`b12e2b28`) sesi 2026-12-27: `cargo test --workspace` lolos **173 passed (23 suites, 46.52s)** termasuk `agh-sys::services_same_as_go` (140 random, 0 diffs), dan `rootlesskit unshare -nm true` exit 0. Blocker lama `NoNewPrivs=1` tidak terjadi di sesi ini; Docker socket lokal tetap tidak tersedia.
- `agh-json` tes `location_local_tz_env` pernah gagal sekali; tidak muncul lagi dalam 23 run. Dugaan (belum terbukti): proses anak menimpa biner oracle induk. Path sudah unik per proses.

## Keputusan yang menunggu pengguna

- Skrip service buatan versi Go (dan port-nya) menjalankan `$(...)` atau backtick dari argumen sebagai root, dan path berkutip bisa lolos. Port dibuat sama. Memperketat berarti beda perilaku, jadi butuh persetujuan.
- Cipher CBC di `override_tls_ciphers` (ADR-018): tanyakan sebelum scope 5 mengubah perilaku.

## Utang harness

- `fastest-addr` dan `aged-data` di branch `harness` lulus pembanding Go lawan Go dengan 0 perbedaan tetap. `safebrowsing`/`parental` (stub lokal, scope 7/10) dan `ipset` (namespace, scope 8) masih terbuka.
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
