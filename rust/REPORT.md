# Bukti penerimaan rewrite Rust

Status saat pengguna meminta stop pada 2026-12-27 WIB. Bukti berasal dari branch `rust-rewrite` atau commit worktree yang disebutkan. Hasil Go lawan Go menguji harness. Bukti itu belum masuk hitungan paritas binary Rust.

## Kebenaran dan integrasi

| Syarat | Bukti saat ini |
|---|---|
| [ ] Semua baris fitur lulus | `python3 rust/tools/features.py` menghasilkan **0/447**. Scope awal memberi bukti tingkat crate. |
| [ ] Padanan tes Go lengkap | Tes crate awal tersedia. Daftar padanan dan pengecualian semua scope belum lengkap. |
| [ ] ≥1 juta query, 0 beda, semua protokol | Binary Rust lengkap belum tersedia. Pada `harness` `143119c0`, uji Go lawan Go untuk `fastest-addr` dan `aged-data` mencatat 0 perbedaan tetap dan 0 paket hilang di tiap sisi. `aged-data` mencatat satu selisih TTL sementara. |
| [ ] App replay 100%, gate, installdiff, authdiff | Hasil Rust lengkap belum tersedia. |
| [ ] Migrasi semua skema dan data dua arah | `prep-config` `63d3d6d6` menguji transisi berurutan dan migrasi langsung semua versi `v1..v34` → `35` pada Go plus `bootstrap`, `sessions.db`, dan reload TLS sertifikat. `s-bbolt` menguji lima unit statistik tulisan Go melalui crate Rust dan memeriksa tulisan baliknya dengan Go. Paritas migrasi dan penyimpanan tingkat aplikasi masih terbuka. |
| [ ] Playwright dengan frontend asli | Belum dijalankan pada Rust. |
| [ ] DHCPv4/v6 di namespace | `prep-dhcp` `7a62e14a` menguji index dan data lease kedua keluarga tanpa socket. Uji pembuatan pasangan `veth0`/`veth1` dalam `rootlesskit unshare -nm` berhasil pada host ini (`exit 0`). Tes frame v4/v6 di oracle dan veth namespace masih terbuka. |
| [ ] Fuzz 1 jam per parser | Fuzz 600 detik `agh-base` lulus (21 tetap, 29.987.400 acak, 0 beda, `seed 2026122601`). Fuzz 600 detik `agh-bbolt --test db scripts_same_as_go` lulus pada `dad33293`/`cd2cfe78` (567 file, 1.203.595 baris skrip, `seed 2026122601`, 0 beda, `602,19s`). `agh-bbolt --test gob decode_same_as_go` terhenti pada ~3m56s saat stop. `agh-urlfilter` lolos `AGH_FUZZ_SECS=2` (5.747 tetap + 13.056 acak, 0 beda). `agh-os` (600s terhenti) dan `agh-sys` 600s masih menunggu. Run 1 jam per parser belum dilakukan. |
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

# prep-dhcp 7a62e14a, dari .worktrees/prep-dhcp/
TMPDIR="$PWD/rust/target" go test -count=1 ./rust/oracle/dhcp ./internal/dhcpd ./internal/dhcpsvc
```

## Keputusan terbuka

- `fastest-addr` pada harness memilih satu alamat yang layak dari dua respons upstream. Pengukuran TCP dengan beberapa kandidat belum tercakup.
- Kesetaraan cipher CBC dari `override_tls_ciphers` menunggu keputusan ADR-018.
- Perubahan pembuatan skrip layanan untuk menangani argumen shell menunggu keputusan pengguna.

## Snapshot yang belum tergabung

| Worktree | Commit lokal | Pekerjaan utama yang masih tertunda |
|---|---|---|
| `s-bbolt` | `cd2cfe78` | `scripts_same_as_go` 600s lolos (`0` beda); masih perlu `gob decode_same_as_go` 600s, cek ulang `real_stats_db`, audit tes Go, gate, review independen. |
| `s2-urlfilter` | `584eb1f8` | `5.747` tetap + `13.056` acak (`2s`) 0 beda; masih perlu audit tes Go, fuzz 600s, benchmark solo, gate, review. |
| `s3-dnsproxy` | `314f56a1` | WIP kompilasi rusak di tengah edit (`E0560` `Request::custom_upstream` belum di `lib.rs`); selesaikan edit, ulang tes `oracle`/`behaviour`, fuzz 600s, benchmark solo, review. |
| `s5-dnscrypt` | `6a109702` | Sertifikat, enkripsi, klien/server, tes interoperabilitas Go↔Rust, fuzz 600s, review. |
| `prep-config` | `63d3d6d6` | Siap digabung (`bootstrap`, `sessions`, `tls_reload`, `v1..v34 -> 35` lulus). |
| `prep-runtime` | `a8d63bbf` | Siap digabung (`rust/oracle/runtime` + `rust/spec/runtime.md` untuk scope 7-10 lulus). |
| `prep-dhcp` | `7a62e14a` | Perlu tambahan oracle `v4_frame`, `v6_frame`, rute HTTP DHCP, dan smoke test `veth`. |
| `harness` | `143119c0` | Perlu audit ulang `go test ./rust/oracle/dnsdiff` & catatan multi-kandidat TCP `fastest-addr`. |

Urutan pekerjaan berikutnya dan pembagian tiga subagen ada di [PROMPT-LANJUT.md](PROMPT-LANJUT.md).
