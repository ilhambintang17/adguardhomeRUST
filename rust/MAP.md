# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. Frontend `client_v2` tidak disentuh.
Keputusan: `DECISIONS.md`. Istilah: `GLOSSARY.md`. Fitur: `FEATURES.md`. Posisi terakhir: `HANDOFF.md`.

| # | Scope | Crate | Status |
|---|---|---|---|
| 0 | Pembanding | `oracle/`, `app-inputs/`, `app-cases/` | selesai (ADR + harness `REVIEW-PLAN.md` ditutup; perlu 1 run `dnsdiff` penuh Go-vs-Go + `agh-mut`) |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | dijeda 2026-12-26 (`s1-base` `b2fdb60a`, `s1-json` `d9305230`, `s1-os` `7cc6f600`), siap lanjutkan & gabung |
| 1b | Codec DNS (prasyarat Scope 2 & 3) | `agh-dnsmsg` | terbuka (harus selesai & ter-merge sebelum Scope 2 dan 3) |
| 2 | Mesin filter | `agh-urlfilter` | terbuka (butuh Scope 1 + `agh-dnsmsg`) |
| 3 | Proxy DNS dasar | `agh-dnsproxy` | terbuka (butuh Scope 1 + `agh-dnsmsg`) |
| M1 | Irisan tipis dan benchmark | `agh-slice` | terbuka |
| 3b | Penyimpanan bbolt (prasyarat Scope 4) | `agh-bbolt` | terbuka (harus selesai sebelum Scope 4 `agh-user`) |
| 4 | Config | `agh-config`, `agh-net`, `agh-user` | terbuka (butuh M1 + `agh-bbolt`) |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | terbuka |
| 6 | DHCP | `agh-dhcp` | terbuka |
| 7 | Filtering | `agh-filtering` | terbuka |
| 8 | Klien | `agh-client` | terbuka |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | terbuka |
| 10 | Pipeline DNS | `agh-dnsforward` | terbuka |
| 11 | Sistem | `agh-sys` | terbuka |
| 12 | Web dan API | `agh-home` | terbuka |
| 13 | Integrasi | semua | terbuka |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.
