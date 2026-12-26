# Serah terima

Diperbarui saat pekerjaan dilanjutkan. Maksimal tiga subagen aktif: W1 meninjau DNSCrypt, W2 menjalankan fuzz DNSProxy, W3 memperbaiki temuan DNSCrypt tanpa build sampai slot Rust berat bebas. `agh-bbolt` sudah tergabung di `98137bf`; tes workspace utama menunggu slot Rust berat kosong.
Prompt penerus terbaru: [PROMPT-LANJUT.md](PROMPT-LANJUT.md). Pengguna meminta maksimal **3 subagen aktif** di luar koordinator. Jaga batas build/fuzz agar host RAM 12 GB tidak thrash; benchmark hanya saat semua pekerjaan build/fuzz berhenti. Aturan penuh ada di `../../PROMPT.md` dan bukti ada di [REPORT.md](REPORT.md).

## Posisi

Branch `rust-rewrite`. Tidak ada push.

| Scope | Crate | Status |
|---|---|---|
| 0 | harness dan ADR | selesai; `dnsdiff` Go lawan Go 0 beda di 12 skenario, `bin/agh-mut` ketahuan (238 beda, butuh ~60 s) |
| 1 | `agh-base`, `agh-json`, `agh-os` | selesai, direview, tergabung |
| 1b | `agh-dnsmsg` | selesai, direview, tergabung |
| 11 | `agh-sys` | selesai, direview, tergabung |
| 3b | `agh-bbolt` | Sumber `s-bbolt` `c837be3` tergabung di `rust-rewrite` merge `98137bf`. P2 direct-open fixture + empat repage ditutup; targeted `real_stats_db` lulus (5 unit asli + 5 per page size). Gob fuzz 600,30s/14.016.855/0 beda; fmt/clippy/aarch64 dan 68 tes Go dilaporkan lulus. Re-review fix independen PASS; tes workspace integrasi utama menunggu W2. |
| 2 | `agh-urlfilter` | `s2-urlfilter` `36f6c944` + audit `1e65f144` + regressions `141ef665` + evidence `03b80c71`, worktree bersih. Five exact DNS cases added (empty engine, whitelist, important, IP, agh1950); Go suites/vet PASS. Previous 600s fuzz predates them, so final 600s rerun pending. Web/API exceptions need review; per-rule memory solo remains. |
| 3 | `agh-dnsproxy` | `s3-dnsproxy` `856af40f` + WIP belum commit. Review P2 ditanggapi dengan empat fixed cases (SOA TTL, CNAME chain, excluded AAAA, PTR local/global); focused Go parity lulus, fmt/clippy/all-target/fuzz 600s dan re-review sedang berjalan. Workspace sebelumnya berhenti hanya di `agh-sys` uid_map EPERM tanpa skip. |
| 5 (DNSCrypt) | `agh-dnscrypt` | `s5-dnscrypt` `e03c399f` WIP commit. Certificate/framing/packet/client/server added; Go↔Rust interop 4 UDP/TCP direction/construction combinations PASS, 17 unit tests + 98.348 short differential inputs PASS; fmt/clippy PASS. Parser fuzz PASS 600,40s/29.148.428 generated/0 beda (seed `1879181995`); aarch64 workspace check PASS 30,97s. Workspace test remains BLOCKED only at rootlesskit uid_map setup. Independent review found P1 TCP read deadlines and P2 DNSCrypt client timeout/address fallback gaps; fixes and re-review pending. Cargo.lock direct-edge diff remains coordinator-owned. |
| Persiapan | harness, config, DHCP, runtime | `harness` `143119c0`, `prep-config` `63d3d6d6` + audit `caa086ca` (7 packages + vet PASS), `prep-runtime` `a8d63bbf` + audit `4b92f01c` (11 packages + vet PASS); `prep-dhcp` `9e36a917` (660 Go tests/3 packages + vet PASS). Semua oracle branches perlu review/integrasi; Rust parity, veth namespace dan residual Go cases masih terbuka. |
| M1, 4 sampai 10, 12, 13 | - | Implementasi setelah pekerjaan Gelombang 1 masih terbuka. |

`FEATURES.md`: 0 dari 447 baris ditandai di `features.done`. Penandaan belum pernah dikerjakan.

## Yang belum terbukti

- `agh-bbolt`: commit `c837be3` menutup P2 direct-open fixture; W2 re-review PASS; tergabung pada `98137bf`. Gob fuzz/gates dari `290a7cd1` plus targeted fix test pass. Tes workspace di branch utama masih pending sampai slot W2 bebas; rootlesskit uid_map tetap blocker yang tidak di-skip.
- `agh-urlfilter`: implementation `36f6c944`, mapping `1e65f144`, regression `141ef665` bersih. Five exact partial DNS cases added; Go tests/vet pass. Final corpus fuzz 600s pending. Remaining web/API partials/exceptions need review; per-rule memory solo remains; workspace UID-map blocked without skip.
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
