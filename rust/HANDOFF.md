# Serah terima

Diperbarui saat pekerjaan dilanjutkan. Maksimal tiga subagen aktif: urlfilter dan dnsproxy sedang fuzz; agen ketiga melengkapi oracle Go DHCP. bbolt sudah commit `290a7cd1`, menunggu review independen. Belum ada merge wave 1.
Prompt penerus terbaru: [PROMPT-LANJUT.md](PROMPT-LANJUT.md). Pengguna meminta maksimal **3 subagen aktif** di luar koordinator. Jaga batas build/fuzz agar host RAM 12 GB tidak thrash; benchmark hanya saat semua pekerjaan build/fuzz berhenti. Aturan penuh ada di `../../PROMPT.md` dan bukti ada di [REPORT.md](REPORT.md).

## Posisi

Branch `rust-rewrite`. Tidak ada push.

| Scope | Crate | Status |
|---|---|---|
| 0 | harness dan ADR | selesai; `dnsdiff` Go lawan Go 0 beda di 12 skenario, `bin/agh-mut` ketahuan (238 beda, butuh ~60 s) |
| 1 | `agh-base`, `agh-json`, `agh-os` | selesai, direview, tergabung |
| 1b | `agh-dnsmsg` | selesai, direview, tergabung |
| 11 | `agh-sys` | selesai, direview, tergabung |
| 3b | `agh-bbolt` | `s-bbolt` `290a7cd1` WIP, penulis selesai. Gob fuzz 600,30s / 14.016.855 stream / 0 beda; `real_stats_db` lolos 5 unit per page size 4096/8192/16384/65536; fmt, clippy, workspace test, aarch64 dan 68 tes Go lolos menurut run worktree. Review independen masih wajib. |
| 2 | `agh-urlfilter` | `s2-urlfilter` `584eb1f8` + perubahan belum commit. Mismatch `@@/*$ctag=test|~none` diperbaiki: Go hanya menganggap `^` asli sebagai match-nothing, bukan `/*` yang dinormalisasi. Regression lulus 5.836 tetap + 24.192 acak, seed `2026122601`, 0 beda; fuzz 600s setelah fix sedang berjalan. |
| 3 | `agh-dnsproxy` | `s3-dnsproxy` `314f56a1` + perubahan belum commit. `Request::custom_upstream` dan validasi route sudah diperbaiki; behaviour 10 kasus dan oracle 92 skrip lolos. Dua fuzz awal berhenti karena race port sementara; setelah retry UDP-first dan barrier, repro 10s lolos 277 skrip/0 beda dan fuzz 600s session `38689` sedang berjalan. |
| 5 (DNSCrypt) | `agh-dnscrypt` | `s5-dnscrypt` `6a109702` WIP. Oracle Go, parser stamp dan tes Rust tersedia. Modul sertifikat, klien dan server belum ada. |
| Persiapan | harness, config, DHCP, runtime | `harness` `143119c0`, `prep-config` `63d3d6d6`, `prep-runtime` `a8d63bbf`; `prep-dhcp` `9bf9e9d` menambah oracle frame v4/v6 dan route HTTP, tes Go + vet lolos. Matriks handler penuh, parity Rust, dan veth namespace masih terbuka. |
| M1, 4 sampai 10, 12, 13 | - | Implementasi setelah pekerjaan Gelombang 1 masih terbuka. |

`FEATURES.md`: 0 dari 447 baris ditandai di `features.done`. Penandaan belum pernah dikerjakan.

## Yang belum terbukti

- `agh-bbolt`: commit `290a7cd1` memiliki gob fuzz 600,30s (14.016.855 stream/0 beda), tes page-size 4096/8192/16384/65536, Go common/freelist 68 tes, fmt, clippy, workspace, dan aarch64 PASS menurut run worktree. Belum review independen, belum merge, dan tes namespace utama masih harus direkonsiliasi.
- `agh-urlfilter`: mismatch hostname/domain ketiga telah diperbaiki dan regression pendek lulus 0 beda. Fuzz penuh 600s sesudah fix sedang berjalan; setelah pass audit seluruh tes `urlfilter@v0.23.4`, ukur waktu/memori per aturan, gate dan review independen.
- `agh-dnsproxy`: fuzz penuh sedang berjalan setelah dua perbaikan race harness. Sesudah pass: bekukan commit, gate, review independen, lalu benchmark solo. Pastikan EDNS/DNS64/pending/3 mode/fallback/UDP source IP/ID acak OS tetap tercakup.
- Fuzz 600 s `agh-base` terbukti lulus dengan zero diff, 21 kasus tetap dan 29.987.400 acak (`seed 2026122601`). `agh-os` dan `agh-sys` 600s fuzz masih dalam antrean setelah `rust-rewrite` stabil.
- Di `rust-rewrite` (`b12e2b28`, diverifikasi sesi 2026-12-27): `cargo test --workspace` lolos **173 passed (23 suites, 46.52s)** termasuk `agh-sys::services_same_as_go` (`0 fixed and 140 random cases, seed 1, 0 differences`), `rootlesskit unshare -nm true` exit 0, dan uji pembuatan pair `veth0`/`veth1` dalam `rootlesskit unshare -nm` berhasil. Blocker lama `NoNewPrivs=1` tidak terjadi di host sesi ini; Docker socket lokal tetap tidak tersedia.
- Saat resume di `rust-rewrite` `d053842d`, `cargo test --workspace` gagal pada `agh-sys::services_same_as_go`: rootlesskit tidak dapat menulis `uid_map` (`newuidmap ... Operation not permitted`); proses melihat `NoNewPrivs: 1`. Smoke command langsung gagal dengan pesan sama. Jangan lewati tes namespace. Agen bbolt kemudian melaporkan tes workspace lulus di worktree-nya; ulangi dan rekonsiliasi bukti setelah merge.
- `agh-json` tes `location_local_tz_env` pernah gagal sekali; tidak muncul lagi dalam 23 run. Dugaan (belum terbukti): proses anak menimpa biner oracle induk. Path sudah unik per proses.

## Keputusan yang menunggu pengguna

- Skrip service buatan versi Go (dan port-nya) menjalankan `$(...)` atau backtick dari argumen sebagai root, dan path berkutip bisa lolos. Port dibuat sama. Memperketat berarti beda perilaku, jadi butuh persetujuan.
- Cipher CBC di `override_tls_ciphers` (ADR-018): tanyakan sebelum scope 5 mengubah perilaku.

## Utang harness

- `fastest-addr` dan `aged-data` di branch `harness` lulus pembanding Go lawan Go dengan 0 perbedaan tetap. Go-Go `fastest-addr` sengaja hanya memberi satu kandidat yang bisa diping; integrasi Go meng-hardcode TCP probe 80/443. Paket upstream Go `internal/fastip` punya tes multi-kandidat dengan port dinamis tinggi dan lulus, tetapi tes integrasi positif tidak dijalankan karena aturan melarang port <1024. `safebrowsing`/`parental` dan `ipset` masih terbuka.
- M1: bandingkan juga dengan `bin/goslice`, bukan hanya Go penuh.

## Lingkungan

- `export RUSTUP_TOOLCHAIN=1.97`. RAM 12 GB: 3 penulis plus reviewer sudah memakai 2,6 GB swap. Maksimal 4 penulis Rust bersamaan dengan `CARGO_BUILD_JOBS=2`.
- `rootlesskit unshare -nm` berhasil di sesi lama tetapi gagal pada resume ini karena `newuidmap`/uid_map. Ulangi setelah merge; jangan anggap satu worktree mewakili branch utama.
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
