# Serah terima

Diperbarui saat pekerjaan dilanjutkan. Maksimal tiga subagen aktif: satu agen memetakan semua tes Go urlfilter, satu menambah coverage DNS64 di dnsproxy, dan satu mengimplementasikan DNSCrypt. Wave 1 belum di-merge; bbolt fix masih menunggu re-review.
Prompt penerus terbaru: [PROMPT-LANJUT.md](PROMPT-LANJUT.md). Pengguna meminta maksimal **3 subagen aktif** di luar koordinator. Jaga batas build/fuzz agar host RAM 12 GB tidak thrash; benchmark hanya saat semua pekerjaan build/fuzz berhenti. Aturan penuh ada di `../../PROMPT.md` dan bukti ada di [REPORT.md](REPORT.md).

## Posisi

Branch `rust-rewrite`. Tidak ada push.

| Scope | Crate | Status |
|---|---|---|
| 0 | harness dan ADR | selesai; `dnsdiff` Go lawan Go 0 beda di 12 skenario, `bin/agh-mut` ketahuan (238 beda, butuh ~60 s) |
| 1 | `agh-base`, `agh-json`, `agh-os` | selesai, direview, tergabung |
| 1b | `agh-dnsmsg` | selesai, direview, tergabung |
| 11 | `agh-sys` | selesai, direview, tergabung |
| 3b | `agh-bbolt` | `s-bbolt` `c837be3` WIP. Menutup review P2 dengan mempertahankan buka langsung fixture historis plus empat repage; targeted `real_stats_db` lulus (5 unit asli + 5 per page size). Gob fuzz 600,30s/14.016.855 stream/0 beda; fmt, clippy, workspace test, aarch64 dan 68 tes Go dilaporkan lulus. Re-review independen dan merge masih wajib. |
| 2 | `agh-urlfilter` | `s2-urlfilter` `36f6c944` WIP, worktree bersih. Final fuzz lulus 600,0013s (5.837 tetap + 3.625.536 acak, seed `2026122601`, 0 beda), fmt/clippy/crate tests/aarch64 PASS; workspace test gagal hanya di rootlesskit `uid_map` tanpa skip. Review tidak menemukan source mismatch, tetapi test-by-test mapping dan per-rule memory measurement masih kurang; mapping sedang dibuat. |
| 3 | `agh-dnsproxy` | `s3-dnsproxy` `856af40f` + WIP belum commit. Review P2 ditanggapi dengan empat fixed cases (SOA TTL, CNAME chain, excluded AAAA, PTR local/global); focused Go parity lulus, fmt/clippy/all-target/fuzz 600s dan re-review sedang berjalan. Workspace sebelumnya berhenti hanya di `agh-sys` uid_map EPERM tanpa skip. |
| 5 (DNSCrypt) | `agh-dnscrypt` | `s5-dnscrypt` `6a109702` + WIP belum commit. Certificate/framing/packet/client/server first pass ditambahkan; parser short differential 93.404 input/0 beda dan Go↔Rust interop 4 kombinasi UDP/TCP × dua arah lulus setelah TXT escape fix. Audit tes Go, final fuzz 600s, gate/review masih terbuka. |
| Persiapan | harness, config, DHCP, runtime | `harness` `143119c0`, `prep-config` `63d3d6d6`, `prep-runtime` `a8d63bbf`; `prep-dhcp` `9e36a917` memperluas frame v4/v6, routes, config validation dan `GO-TEST-MAP.md`; `go test` 660 tests/3 packages + vet lolos. Rust parity dan veth namespace masih terbuka. |
| M1, 4 sampai 10, 12, 13 | - | Implementasi setelah pekerjaan Gelombang 1 masih terbuka. |

`FEATURES.md`: 0 dari 447 baris ditandai di `features.done`. Penandaan belum pernah dikerjakan.

## Yang belum terbukti

- `agh-bbolt`: commit `290a7cd1` memiliki gob fuzz 600,30s (14.016.855 stream/0 beda), tes page-size 4096/8192/16384/65536, Go common/freelist 68 tes, fmt, clippy, workspace, dan aarch64 PASS menurut run worktree. Belum review independen, belum merge, dan tes namespace utama masih harus direkonsiliasi.
- `agh-urlfilter`: commit `36f6c944` bersih; final fuzz/gate crate lulus (5.837 tetap + 3.625.536 acak/0 beda, fmt/clippy/aarch64). Review independen tidak menemukan source mismatch, tetapi meminta mapping tiap tes Go ke kasus Rust/exception dan per-rule memory measurement. Mapping dikerjakan agen; pengukuran solo koordinator. Workspace test terhalang uid_map tanpa skip.
- `agh-dnsproxy`: commit `856af40f` punya fuzz/gates PASS (15.865 scripts, 0 beda; workspace hanya uid_map block). Review P2 ditanggapi dengan focused tests untuk SOA TTL, CNAME chain, excluded AAAA, PTR local/global; focused Go parity lulus. W2 menjalankan gate/fuzz ulang dan commit; re-review lalu benchmark solo masih perlu.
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
