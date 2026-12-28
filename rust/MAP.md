# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. `client_v2` tidak disentuh. Keputusan: `DECISIONS.md`. Pembagian agen: `../../PROMPT-LANJUT.md`.

| # | Scope | Crate | Status 2026-12-28 | Agen |
|---|---|---|---|---|
| 0 | Pembanding | `oracle/` | di `rust-rewrite` | R1 (sisa skenario) |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | di `rust-rewrite` | - |
| 1b | Codec DNS | `agh-dnsmsg` | di `rust-rewrite` | - |
| 2 | Mesin filter | `agh-urlfilter` | di `rust-rewrite`; worktree `s2-urlfilter` commit `014f965c` melaporkan test 5.866/0, fmt/clippy/aarch64 dan 5 putaran ukur memori PASS; belum diverifikasi koordinator/review/merge | A1 (berikutnya Scope 5) |
| 3 | Proxy DNS dasar | `agh-dnsproxy` | di `rust-rewrite` | - |
| 3b | bbolt | `agh-bbolt` | Ada di main; `.worktrees/s-bbolt` commit `b07a4744` menambah oracle/test overflow sparse, belum dijalankan. Review menemukan risiko `read_page` mengalokasikan seluruh span; belum ada fix atau fuzz ulang, merge belum diputuskan | A4 (WIP investigasi) |
| M1 | Irisan dan benchmark | `agh-slice` | LULUS | - |
| 4 | Config | `agh-config` | Worktree `s2-urlfilter` merge sinkronisasi `bdd7410`; koordinator menjalankan `cargo test -p agh-config`: 4 load + 8 oracle PASS. Fixture open `fuzz-600s-port3-0.yaml` nyata; dua fuzz seed, clippy/aarch64 terbaru, review, merge ke main masih terbuka | antrean config/review |
| 4 | Net, user | `agh-net`, `agh-user` | WIP belum di-merge/review; branch `s5-dnscrypt`, head `76466e2e`, working tree bersih; full gate/review belum terbukti | - |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | DNSProxy masih parsial di `.worktrees/s3-dnsproxy`; DNSCrypt `.worktrees/s5-dnscrypt` commit `01f4c6a2` merapikan map/HANDOFF. Koordinator menjalankan hostile TCP fuzz 625,07s/0 beda; UDP timed fuzz belum ada (baru 40 fixed probe/konstruksi). REFUSED cert, full bad-nonce exchange, stamp fields, XSalsa display, XChaCha tamper masih terbuka; tidak merge | A3 (WIP) |
| 6 | DHCP | `agh-dhcp` | `.worktrees/prep-dhcp` commit `7def40ad`: fix empty option 82 dan exact regression ada; fuzz setelah fix menemukan mismatch DHCPv6 di seed batch `2026160951..2026161000`, case 2, step 18. Test v6 regression ditambahkan tapi belum dijalankan; full 600s belum PASS. Paket 7/42/12 serta fmt/clippy/aarch64 baru bukti agen; veth DHCPv4/v6 masih belum ada | A2 (WIP) |
| 7 | Filtering | `agh-filtering` | `.worktrees/prep-runtime` commit `3226fe41`; agen melaporkan package + 600s parser fuzz urlfilter/filtering dan clippy PASS, tetapi belum diverifikasi ulang koordinator atau review independen. Workspace fmt tetap berbeda di `agh-urlfilter/tests/oracle.rs:1600`; aarch64 dan RSS/benchmark belum terbukti | A4 |
| 8 | Klien | `agh-client` | oracle siap, port belum | A6 |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | Worktree `s1-json` HEAD `96fa4da9`, partial: 14 querylog + 10 stats focused tests historis; between-row `older_than`, HTTP model/Go map, fuzz/review/workspace/aarch64 masih open. Cargo.lock dirty untuk koordinator | antrean setelah tiga agen |
| 10 | Pipeline DNS | `agh-dnsforward` | Implementasi sudah ada di `.worktrees/s1-os`, WIP test-only commit `749d2286` menambah trailing-slash ClientID cases; Go/Cargo belum dijalankan untuk tes baru. Agen melaporkan crate/fuzz PASS sebelum perubahan test, belum diverifikasi koordinator. Review menemukan `rust/MAP.md`/Go-test map stale, path ClientID DoH dan timeout/cancel coverage masih perlu ditutup | A4 (WIP) |
| 11 | Sistem | `agh-sys` | di `rust-rewrite` | - |
| 12 | Web dan API | `agh-home` | terbuka | A9 |
| 13 | Integrasi | semua | terbuka | semua |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.

## Resume koordinator 2026-12-28

Instruksi pengguna terbaru: tepat 3 subagent aktif; instruksi lima agen dalam dokumen historis tidak berlaku untuk run ini. Worktree bersih saat resume, HEAD utama `5d35b744`.

| Aktif | Worktree | Tugas |
|---|---|---|
| 1 | `prep-dhcp` | Jalankan regresi DHCPv6 baru, perbaiki mismatch live-Go, lalu fuzz 600 detik setelah perubahan terakhir. |
| 2 | `s-bbolt` | Verifikasi oracle/test sparse overflow dan perbaiki risiko alokasi tanpa menolak format yang Go baca. |
| 3 | `s5-dnscrypt` | Tambah fuzz UDP ke loop timed, tutup kasus Go-map yang bisa dijangkau, lalu jalankan fuzz 600 detik. |

Gate awal setelah stop: exit 101 (156 lulus, 7 gagal, 1 ignored, 16 suite); 7 kegagalan DNSCrypt socket/listener `Operation not permitted` di sandbox standar. Bukti lengkap ada di `REPORT.md`; gate belum PASS.
