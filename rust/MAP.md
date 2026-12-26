# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. Frontend `client_v2` tidak disentuh.
Keputusan: `DECISIONS.md`. Istilah: `GLOSSARY.md`. Fitur: `FEATURES.md`. Posisi terakhir: `HANDOFF.md`.

| # | Scope | Crate | Status |
|---|---|---|---|
| 0 | Pembanding | `oracle/`, `app-inputs/`, `app-cases/` | selesai, diverifikasi 2026-12-26 (Go lawan Go 0 beda di 12 skenario; `agh-mut` ketahuan) |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite` (`f546816d`) |
| 1b | Codec DNS (prasyarat Scope 2 & 3) | `agh-dnsmsg` | selesai 2026-12-26, sudah di `rust-rewrite` |
| 2 | Mesin filter | `agh-urlfilter` | claimed Slot B (2026-12-27): `s2-urlfilter` `a2b973c7` WIP, selesaikan regex, fuzz 600s, ukur memori, siap review. |
| 3 | Proxy DNS dasar | `agh-dnsproxy` | claimed Slot C (2026-12-27): `s3-dnsproxy` `b09cdea6` WIP, selesaikan oracle/behaviour, fuzz 600s, siap review. |
| M1 | Irisan tipis dan benchmark | `agh-slice` | terbuka |
| 3b | Penyimpanan bbolt (prasyarat Scope 4) | `agh-bbolt` | claimed Slot A (2026-12-27): `s-bbolt` `dad33293` WIP, tuntaskan fuzz 600s db/gob + audit tes Go, siap review independen. |
| 4 | Config | `agh-config`, `agh-net`, `agh-user` | Oracle migrasi `prep-config` `5512bfed`, port menunggu M1 dan `agh-bbolt`. |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | `s5-dnscrypt` `6a109702` WIP. Oracle dan stamp ada, klien/server belum ada. |
| 6 | DHCP | `agh-dhcp` | Oracle lease dan rencana veth `prep-dhcp` `7a62e14a`, port menunggu config. |
| 7 | Filtering | `agh-filtering` | terbuka |
| 8 | Klien | `agh-client` | terbuka |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | terbuka |
| 10 | Pipeline DNS | `agh-dnsforward` | terbuka |
| 11 | Sistem | `agh-sys` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite`; fuzz 600 s belum diulang sesudah ubahan `run` |
| 12 | Web dan API | `agh-home` | terbuka |
| 13 | Integrasi | semua | terbuka |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.
