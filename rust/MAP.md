# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. `client_v2` tidak disentuh. Keputusan: `DECISIONS.md`. Pembagian agen: `../../PROMPT-LANJUT.md`.

| # | Scope | Crate | Status 2026-12-27 | Agen |
|---|---|---|---|---|
| 0 | Pembanding | `oracle/` | di `rust-rewrite` | R1 (sisa skenario) |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | di `rust-rewrite` | - |
| 1b | Codec DNS | `agh-dnsmsg` | di `rust-rewrite` | - |
| 2 | Mesin filter | `agh-urlfilter` | di `rust-rewrite`; worktree `s2-urlfilter` commit `014f965c` melaporkan test 5.866/0, fmt/clippy/aarch64 dan 5 putaran ukur memori PASS; belum diverifikasi koordinator/review/merge | A1 (berikutnya Scope 5) |
| 3 | Proxy DNS dasar | `agh-dnsproxy` | di `rust-rewrite` | - |
| 3b | bbolt | `agh-bbolt` | di `rust-rewrite` | - |
| M1 | Irisan dan benchmark | `agh-slice` | LULUS | - |
| 4 | Config | `agh-config` | WIP `cc47c3b` belum di-merge/review; branch `s2-urlfilter`; fixture `!!binary` dikoreksi sesuai Go, fixed corpus 40 beda dan random 12 beda; fmt/clippy lulus, fuzz 600 detik belum lulus | A1 |
| 4 | Net, user | `agh-net`, `agh-user` | WIP belum di-merge/review; branch `s5-dnscrypt`, head `76466e2e`, working tree bersih; full gate/review belum terbukti | - |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | WIP sampai `ab55a327` di `s3-dnsproxy`; DoQ ALPN + malformed stamp focused PASS dilaporkan. Lazy QUIC constructor RED test baru menunggu Cargo; full crate socket bind terhalang, aarch64 toolchain tak ada, reuse/fuzz/review/workspace terbuka | A1 |
| 6 | DHCP | `agh-dhcp` | WIP `979e167` di `prep-dhcp`; hostname fix dan Go oracle tests; DHCPv6 Confirm + RELEASE→rediscover Rust wire tests baru menunggu giliran Cargo. Fuzz 600s, namespace/veth, remaining map dan full server terbuka | A2 |
| 7 | Filtering | `agh-filtering` | WIP `2562188d` di `prep-runtime`: 16 unit + 3 integration, smoke 10s 4,762/0, fuzz 600s 260,364/0; fmt/clippy/crate test/aarch64 lulus. Hashprefix/cache, service catalog, dynamic updates, full Go map/workspace/review masih terbuka | Koordinator |
| 8 | Klien | `agh-client` | oracle siap, port belum | A6 |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | Worktree `s1-json` commits sampai `2051f8d`; Go suites PASS dan focused Rust 14 querylog + 10 stats PASS dilaporkan. `older_than` between-row Rust test masih menunggu Cargo; HTTP model/Go map partial; `Cargo.lock` dirty untuk rekonsiliasi | Scope 9 |
| 10 | Pipeline DNS | `agh-dnsforward` | oracle siap, port belum | A8 |
| 11 | Sistem | `agh-sys` | di `rust-rewrite` | - |
| 12 | Web dan API | `agh-home` | terbuka | A9 |
| 13 | Integrasi | semua | terbuka | semua |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.
