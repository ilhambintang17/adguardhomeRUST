# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. `client_v2` tidak disentuh. Keputusan: `DECISIONS.md`. Pembagian agen: `../../PROMPT-LANJUT.md`.

| # | Scope | Crate | Status 2026-12-27 | Agen |
|---|---|---|---|---|
| 0 | Pembanding | `oracle/` | di `rust-rewrite` | R1 (sisa skenario) |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | di `rust-rewrite` | - |
| 1b | Codec DNS | `agh-dnsmsg` | di `rust-rewrite` | - |
| 2 | Mesin filter | `agh-urlfilter` | di `rust-rewrite` | - |
| 3 | Proxy DNS dasar | `agh-dnsproxy` | di `rust-rewrite` | - |
| 3b | bbolt | `agh-bbolt` | di `rust-rewrite` | - |
| M1 | Irisan dan benchmark | `agh-slice` | LULUS | - |
| 4 | Config | `agh-config` | WIP belum di-merge/review; branch `s2-urlfilter`, working tree dirty, fuzz 600 detik belum selesai | A1 |
| 4 | Net, user | `agh-net`, `agh-user` | WIP belum di-merge/review; branch `s5-dnscrypt`, working tree dirty, beberapa fuzz/gate masih berjalan | A2 |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | DNSCrypt, DoT, DoH h1/h2 ada; DoH3/DoQ WIP belum terverifikasi ulang setelah dependency fetch | A3 |
| 6 | DHCP | `agh-dhcp` | WIP belum di-merge/review: `leases.json` silang dan validasi v4 dasar di `prep-dhcp` commit `4ea4eb2d`; handler, route, v6, veth, fuzz masih terbuka | A4 |
| 7 | Filtering | `agh-filtering` | oracle siap, port belum | A5 |
| 8 | Klien | `agh-client` | oracle siap, port belum | A6 |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | oracle siap, port belum | A7 |
| 10 | Pipeline DNS | `agh-dnsforward` | oracle siap, port belum | A8 |
| 11 | Sistem | `agh-sys` | di `rust-rewrite` | - |
| 12 | Web dan API | `agh-home` | terbuka | A9 |
| 13 | Integrasi | semua | terbuka | semua |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.
