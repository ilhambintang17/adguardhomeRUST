# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. Frontend `client_v2` tidak disentuh.
Keputusan: `DECISIONS.md`. Istilah: `GLOSSARY.md`. Fitur: `FEATURES.md`. Posisi terakhir: `HANDOFF.md`.

| # | Scope | Crate | Status |
|---|---|---|---|
| 0 | Pembanding | `oracle/`, `app-inputs/`, `app-cases/` | selesai, sisa temuan di `REVIEW-PLAN.md` |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | setengah jalan, dijeda 2026-12-25, branch `s1-base`, `s1-json`, `s1-os` |
| 2 | Mesin filter | `agh-urlfilter` | terbuka |
| 3 | Proxy DNS dasar | `agh-dnsmsg`, `agh-dnsproxy` | terbuka |
| M1 | Irisan tipis dan benchmark | `agh-slice` | terbuka |
| 4 | Config | `agh-config`, `agh-net` | terbuka |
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
