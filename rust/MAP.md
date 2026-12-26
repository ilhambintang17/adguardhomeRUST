# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. Frontend `client_v2` tidak disentuh.
Keputusan: `DECISIONS.md`. Istilah: `GLOSSARY.md`. Fitur: `FEATURES.md`. Posisi terakhir: `HANDOFF.md`.

| # | Scope | Crate | Status |
|---|---|---|---|
| 0 | Pembanding | `oracle/`, `app-inputs/`, `app-cases/` | selesai, diverifikasi 2026-12-26 (Go lawan Go 0 beda di 12 skenario; `agh-mut` ketahuan) |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite` (`f546816d`) |
| 1b | Codec DNS (prasyarat Scope 2 & 3) | `agh-dnsmsg` | selesai 2026-12-26, sudah di `rust-rewrite` |
| 2 | Mesin filter | `agh-urlfilter` | `s2-urlfilter` `584eb1f8` + WIP belum commit. Mismatch hostname `@@/*$ctag=test|~none` diperbaiki; 5.836 tetap + 24.192 acak, 4,013s, 0 beda. Fuzz ulang 600s sedang berjalan; audit tes Go, ukur memori, gate, review masih terbuka. |
| 3 | Proxy DNS dasar | `agh-dnsproxy` | `s3-dnsproxy` `314f56a1` + WIP belum commit. Field `custom_upstream`/validasi route diperbaiki; tests 10 behaviour + 92 oracle scripts lulus. Fuzz 600s setelah fix race port sedang berjalan; benchmark dan review masih terbuka. |
| M1 | Irisan tipis dan benchmark | `agh-slice` | terbuka |
| 3b | Penyimpanan bbolt (prasyarat Scope 4) | `agh-bbolt` | `s-bbolt` `290a7cd1` WIP siap review. Gob fuzz 600,30s/14.016.855 stream/0 beda; page-size fixture, Go common/freelist, fmt, clippy, workspace, aarch64 lulus menurut laporan worktree; review independen dan integrasi masih wajib. |
| 4 | Config | `agh-config`, `agh-net`, `agh-user` | Oracle migrasi+bootstrap+session+tls `prep-config` `63d3d6d6` (siap), port menunggu M1 dan `agh-bbolt`. |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | `s5-dnscrypt` `6a109702` WIP. Oracle dan stamp ada, klien/server belum ada. |
| 6 | DHCP | `agh-dhcp` | Oracle `prep-dhcp` `9bf9e9d`: lease, HTTP route, fake-device frame v4/v6 dasar; Go test + vet lulus. Port Rust, matriks handler penuh, parity dan veth namespace masih terbuka; implementasi menunggu config. |
| 7 | Filtering | `agh-filtering` | Oracle `prep-runtime` `a8d63bbf` siap (`go test` lolos); implementasi Rust menunggu M1 & config. |
| 8 | Klien | `agh-client` | Oracle `prep-runtime` `a8d63bbf` siap; implementasi Rust terbuka. |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | Oracle `prep-runtime` `a8d63bbf` siap; implementasi Rust terbuka. |
| 10 | Pipeline DNS | `agh-dnsforward` | Oracle `prep-runtime` `a8d63bbf` siap; implementasi Rust terbuka. |
| 11 | Sistem | `agh-sys` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite`; fuzz 600 s belum diulang sesudah ubahan `run` |
| 12 | Web dan API | `agh-home` | terbuka |
| 13 | Integrasi | semua | terbuka |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.
