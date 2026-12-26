# Serah terima

Diperbarui 2026-12-27 saat pengguna meminta stop. Semua subagen dan job tugas dihentikan. Snapshot WIP ada di commit lokal pada worktree masing-masing.
Prompt penerus terbaru: [PROMPT-LANJUT.md](PROMPT-LANJUT.md). Gunakan maksimal lima subagen aktif sekaligus (batasi ≤3–4 build/fuzz Rust bersamaan dengan `CARGO_BUILD_JOBS=2`; slot lain untuk oracle Go, harness, atau reviewer read-only). Aturan lengkap ada di `../../PROMPT.md` dan bukti terbaru di [REPORT.md](REPORT.md).

## Posisi

Branch `rust-rewrite`. Tidak ada push.

| Scope | Crate | Status |
|---|---|---|
| 0 | harness dan ADR | selesai; `dnsdiff` Go lawan Go 0 beda di 12 skenario, `bin/agh-mut` ketahuan (238 beda, butuh ~60 s) |
| 1 | `agh-base`, `agh-json`, `agh-os` | selesai, direview, tergabung |
| 1b | `agh-dnsmsg` | selesai, direview, tergabung |
| 11 | `agh-sys` | selesai, direview, tergabung |
| 3b | `agh-bbolt` | `s-bbolt` `cd2cfe78` WIP (`2734430f` kode + `scripts_same_as_go` 600s fuzz lolos: 567 files, 1.203.595 baris, seed `2026122601`, 0 beda). Masih perlu `decode_same_as_go` 600s penuh, cek ulang `real_stats_db`, audit tes Go, gate, dan review independen. |
| 2 | `agh-urlfilter` | `s2-urlfilter` `584eb1f8` WIP (perbaikan regex/Unicode/`badfilter`; `matches` 3/3 lolos; `differential_urlfilter` pada `AGH_FUZZ_SECS=2`: 5.747 kasus tetap + 13.056 acak, seed 1, 0 beda). Masih perlu audit tes Go, fuzz 600s, benchmark solo, gate, dan review. |
| 3 | `agh-dnsproxy` | `s3-dnsproxy` `314f56a1` WIP (sebelum edit terakhir `oracle` sempat lolos 92 skrip / 0 beda; **saat ini berhenti di tengah edit (`E0560`)**: `server.rs` & `behaviour.rs` mengisi `Request::custom_upstream: None`, field belum ditambahkan di `lib.rs`, plus WIP `Routes::validate_private`). |
| 5 (DNSCrypt) | `agh-dnscrypt` | `s5-dnscrypt` `6a109702` WIP. Oracle Go, parser stamp dan tes Rust tersedia. Modul sertifikat, klien dan server belum ada. |
| Persiapan | harness, config, DHCP, runtime | `harness` `143119c0`, `prep-config` `63d3d6d6` (tambah `bootstrap`, `sessions`, `tls_reload`, `TestDirectMigrationsTo35` — Go tes lolos), `prep-runtime` `a8d63bbf` (oracle + `spec/runtime.md` untuk filtering/client/querylog/stats/dnsforward — `go test` lolos 4 suite), `prep-dhcp` `7a62e14a` (masih perlu oracle `v4_frame`/`v6_frame`, rute HTTP DHCP, dan tes veth). |
| M1, 4 sampai 10, 12, 13 | - | Implementasi setelah pekerjaan Gelombang 1 masih terbuka. |

`FEATURES.md`: 0 dari 447 baris ditandai di `features.done`. Penandaan belum pernah dikerjakan.

## Yang belum terbukti

- `agh-bbolt`: `scripts_same_as_go` 600s lolos (`567 files, 1203595 script lines, seed 2026122601, 0 differences`, 602.19s); `gob decode_same_as_go` 600s terhenti di ~3m56s saat stop dan perlu diulang penuh + review independen ulang.
- `agh-urlfilter`: fuzz 600s (`AGH_FUZZ_SECS=600`), audit seluruh tes `urlfilter@v0.23.4`, benchmark solo (`bench.go` vs `measure.rs`), dan review independen.
- `agh-dnsproxy`: tuntaskan `Request::custom_upstream` (`src/lib.rs`) & `Routes::validate_private` (`src/route.rs`), verifikasi EDNS/DNS64/pending/3 mode upstream (termasuk multi-kandidat `fastest_addr` port tinggi)/fallback/UDP source IP/ID acak OS, fuzz 600s, gate, benchmark solo, dan review.
- Fuzz 600 s `agh-base` terbukti lulus dengan zero diff, 21 kasus tetap dan 29.987.400 acak (`seed 2026122601`). `agh-os` dan `agh-sys` 600s fuzz masih dalam antrean setelah `rust-rewrite` stabil.
- Di `rust-rewrite` (`b12e2b28`, diverifikasi sesi 2026-12-27): `cargo test --workspace` lolos **173 passed (23 suites, 46.52s)** termasuk `agh-sys::services_same_as_go` (`0 fixed and 140 random cases, seed 1, 0 differences`), `rootlesskit unshare -nm true` exit 0, dan uji pembuatan pair `veth0`/`veth1` dalam `rootlesskit unshare -nm` berhasil. Blocker lama `NoNewPrivs=1` tidak terjadi di host sesi ini; Docker socket lokal tetap tidak tersedia.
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
