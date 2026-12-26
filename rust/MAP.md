# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. Frontend `client_v2` tidak disentuh.
Keputusan: `DECISIONS.md`. Istilah: `GLOSSARY.md`. Fitur: `FEATURES.md`. Posisi terakhir: `HANDOFF.md`.

| # | Scope | Crate | Status |
|---|---|---|---|
| 0 | Pembanding | `oracle/`, `app-inputs/`, `app-cases/` | selesai, diverifikasi 2026-12-26 (Go lawan Go 0 beda di 12 skenario; `agh-mut` ketahuan) |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite` (`f546816d`) |
| 1b | Codec DNS (prasyarat Scope 2 & 3) | `agh-dnsmsg` | selesai 2026-12-26, sudah di `rust-rewrite` |
| 2 | Mesin filter | `agh-urlfilter` | `s2-urlfilter` `584eb1f8` WIP (perbaikan regex/Unicode/`badfilter`, 5.747 tetap + 13.056 acak pada 2s, 0 beda; lanjut audit Go test, fuzz 600s, ukur memori, review). |
| 3 | Proxy DNS dasar | `agh-dnsproxy` | `s3-dnsproxy` `314f56a1` WIP (**berhenti di tengah edit `E0560`**: `Request::custom_upstream` belum di `lib.rs` + WIP `route::validate_private`; selesaikan edit, uji oracle/behaviour, fuzz 600s, review). |
| M1 | Irisan tipis dan benchmark | `agh-slice` | terbuka |
| 3b | Penyimpanan bbolt (prasyarat Scope 4) | `agh-bbolt` | `s-bbolt` `cd2cfe78` WIP (`scripts_same_as_go` 600s lolos 1.203.595 baris/0 beda; masih perlu `decode_same_as_go` 600s, audit Go test, gate, review independen). |
| 4 | Config | `agh-config`, `agh-net`, `agh-user` | Oracle migrasi+bootstrap+session+tls `prep-config` `63d3d6d6` (siap), port menunggu M1 dan `agh-bbolt`. |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | `s5-dnscrypt` `6a109702` WIP. Oracle dan stamp ada, klien/server belum ada. |
| 6 | DHCP | `agh-dhcp` | Oracle lease dan rencana veth `prep-dhcp` `7a62e14a` (masih perlu oracle `v4_frame`/`v6_frame` + HTTP routes + tes veth), port menunggu config. |
| 7 | Filtering | `agh-filtering` | Oracle `prep-runtime` `a8d63bbf` siap (`go test` lolos); implementasi Rust menunggu M1 & config. |
| 8 | Klien | `agh-client` | Oracle `prep-runtime` `a8d63bbf` siap; implementasi Rust terbuka. |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | Oracle `prep-runtime` `a8d63bbf` siap; implementasi Rust terbuka. |
| 10 | Pipeline DNS | `agh-dnsforward` | Oracle `prep-runtime` `a8d63bbf` siap; implementasi Rust terbuka. |
| 11 | Sistem | `agh-sys` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite`; fuzz 600 s belum diulang sesudah ubahan `run` |
| 12 | Web dan API | `agh-home` | terbuka |
| 13 | Integrasi | semua | terbuka |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.
