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
| 4 | Config | `agh-config` | Worktree `s2-urlfilter` merge sinkronisasi `bdd7410`; koordinator menjalankan `cargo test -p agh-config`: 4 load + 8 oracle PASS. Fixture open `fuzz-600s-port3-0.yaml` nyata; dua fuzz seed, clippy/aarch64 terbaru, review, merge ke main masih terbuka | antrean config/review |
| 4 | Net, user | `agh-net`, `agh-user` | WIP belum di-merge/review; branch `s5-dnscrypt`, head `76466e2e`, working tree bersih; full gate/review belum terbukti | - |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | Worktree `s3-dnsproxy` HEAD `8ee71dd1`; live `LazyEndpoint` dan socketless constructor test ada. `plain_proxy_go` pernah gagal 1× lalu 3× lulus, belum ada penyebab; Go-test map/fuzz 600s/review/workspace masih terbuka | A3 |
| 6 | DHCP | `agh-dhcp` | Worktree `prep-dhcp` HEAD `96361fbf`; compile issue test diperbaiki dan options/hostname tests dilaporkan PASS. Fuzz stop 53,14s pada raw Ethernet DHCPDISCOVER mismatch; fix/regression berjalan. Namespace/Docker belum tersedia | A2 |
| 7 | Filtering | `agh-filtering` | Worktree `prep-runtime` HEAD `2420e295` bersih. Hook replay ops kini berbagi generator sequence dengan fuzz live. Laporan author: seed `2026122803` gagal di sequence 185 (exit 101), payload mismatch tidak tersimpan; rerun koordinator pada versi sebelumnya lolos melewati sequence 331. Exact replay setelah hook belum dijalankan. Baseline Go saat ini terblokir izin socket/unshare. Tiga fuzz 600 s, gate crate, aarch64, RSS/rebuild, dan review masih terbuka | A4 |
| 8 | Klien | `agh-client` | oracle siap, port belum | A6 |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | Worktree `s1-json` HEAD `96fa4da9`, partial: 14 querylog + 10 stats focused tests historis; between-row `older_than`, HTTP model/Go map, fuzz/review/workspace/aarch64 masih open. Cargo.lock dirty untuk koordinator | antrean setelah tiga agen |
| 10 | Pipeline DNS | `agh-dnsforward` | oracle siap, port belum | A8 |
| 11 | Sistem | `agh-sys` | di `rust-rewrite` | - |
| 12 | Web dan API | `agh-home` | terbuka | A9 |
| 13 | Integrasi | semua | terbuka | semua |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.
