# Bukti penerimaan rewrite Rust

Status saat pengguna meminta stop pada 2026-12-27 WIB. Bukti berasal dari branch `rust-rewrite` atau commit worktree yang disebutkan. Hasil Go lawan Go menguji harness. Bukti itu belum masuk hitungan paritas binary Rust.

## Kebenaran dan integrasi

| Syarat | Bukti saat ini |
|---|---|
| [ ] Semua baris fitur lulus | `python3 rust/tools/features.py` menghasilkan **0/447**. Scope awal memberi bukti tingkat crate. |
| [ ] Padanan tes Go lengkap | Tes crate awal tersedia. Daftar padanan dan pengecualian semua scope belum lengkap. |
| [ ] ≥1 juta query, 0 beda, semua protokol | Binary Rust lengkap belum tersedia. Pada `harness` `143119c0`, uji Go lawan Go untuk `fastest-addr` dan `aged-data` mencatat 0 perbedaan tetap dan 0 paket hilang di tiap sisi. `aged-data` mencatat satu selisih TTL sementara. |
| [ ] App replay 100%, gate, installdiff, authdiff | Hasil Rust lengkap belum tersedia. |
| [ ] Migrasi semua skema dan data dua arah | `prep-config` `5512bfed` menguji 35 transisi Go dengan fixture Go. `s-bbolt` menguji lima unit statistik tulisan Go melalui crate Rust dan memeriksa tulisan baliknya dengan Go. Paritas migrasi dan penyimpanan tingkat aplikasi masih terbuka. |
| [ ] Playwright dengan frontend asli | Belum dijalankan pada Rust. |
| [ ] DHCPv4/v6 di namespace | `prep-dhcp` `7a62e14a` menguji index dan data lease kedua keluarga tanpa socket. Tes frame di veth menunggu namespace. |
| [ ] Fuzz 1 jam per parser | Fuzz 600 detik `agh-base` lulus dengan 21 kasus tetap, 29.987.400 input acak, dan 0 perbedaan, seed `2026122601`. Pengujian `agh-os` dan bbolt dihentikan dengan exit 143. Oracle `agh-sys` belum sempat mulai dalam antrean fuzz. Run 1 jam belum dilakukan. |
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
# rust-rewrite b12e2b28, dari rust/
export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2
cargo test --workspace
AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-base -p agh-os -p agh-sys --test oracle --no-fail-fast -- --nocapture --test-threads=1

# harness 143119c0, dari .worktrees/harness/
go test ./rust/oracle/dnsdiff
go build -o rust/target/dnsdiff ./rust/oracle/dnsdiff
TMPDIR="$PWD/rust/target" rust/target/dnsdiff -a ../../bin/agh-go -b ../../bin/agh-go -ageddata ../../bin/ageddata -s aged-data,fastest-addr -n 1600 -seq 320 -bad 160 -par 1 -port 24400 -slack 0

# prep-config 5512bfed, dari .worktrees/prep-config/
TMPDIR="$PWD/rust/target" go test -count=1 ./rust/oracle/config ./internal/configmigrate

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
| `s-bbolt` | `dad33293` | Fuzz diferensial DB dan gob, review ulang. |
| `s2-urlfilter` | `a2b973c7` | Perbedaan regex pada kasus acak, fuzz, benchmark, review. |
| `s3-dnsproxy` | `b09cdea6` | Ulang tes setelah perubahan terakhir, fuzz, benchmark, review. |
| `s5-dnscrypt` | `6a109702` | Sertifikat, enkripsi, klien/server, tes interoperabilitas, fuzz, review. |

Urutan pekerjaan berikutnya dan pembagian tiga subagen ada di [PROMPT-LANJUT.md](PROMPT-LANJUT.md).
