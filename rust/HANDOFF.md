# Serah terima

Diperbarui 2026-12-27 setelah resume. Posisi, pembagian scope, dan syarat penuh: `../../PROMPT-LANJUT.md`. Status per scope: `MAP.md`. Bukti dan kekurangannya: `REPORT.md`.

## Posisi live
- Checkout utama `rust-rewrite` bersih; perubahan handoff terbaru sudah dikomit. Gate historis dan semua batasan yang belum terbukti tetap tercatat di `REPORT.md`; jangan menganggap pekerjaan worktree sudah tergabung.
- Runtime saat ini menyediakan koordinator + 3 subagent aktif (batas 4 total). Semua Cargo lewat `rust/tools/slot.sh`; pada saat pembaruan, Scope 9 memegang giliran Cargo, sementara A1 dan A2 mengerjakan pemetaan/oracle tanpa kompilasi. Slot penulis yang selesai langsung dialihkan ke scope berikutnya.
- A1 menyelesaikan Scope 2 pada `.worktrees/s2-urlfilter`, commit `014f965c` (`wip: measure urlfilter memory per rule`), worktree bersih. Laporan agen: fmt, test seluruh target (5.866 input tetap, 0 beda), clippy, aarch64, dan lima putaran ukur memori per aturan lulus; median yang dilaporkan 158,02 B/rule dan RSS warmed 18.112 KiB untuk Rust vs 6.875,83 B/rule dan 679.476 KiB untuk Go. Bukti belum diverifikasi ulang koordinator, review dan merge belum dilakukan. Agen sekarang ditugaskan ke Scope 5 transport di worktree `.worktrees/s3-dnsproxy`; `rust/Cargo.lock` di worktree itu sudah kotor sebelum tugas dan tidak boleh disentuh agen.
- A2 melanjutkan Scope 6 DHCP di `.worktrees/prep-dhcp`, commit `7f03b0e1` (`wip: fix DHCPv4 hostname normalization parity`), worktree bersih. Agen melaporkan Go 14 subkasus; Rust 3 unit + 37 integration, fmt, clippy dan aarch64 PASS; hostname RED sebelum fix lalu cocok (`MY--Printer.Example` → `my-printer.example`). Koordinator belum menjalankan ulang. Fuzz 600 detik, namespace/veth, remaining map dan full server tetap terbuka; A2 kembali mengerjakan oracle/pemetaan tanpa Cargo.
- Scope 9 di `.worktrees/s1-json` melanjutkan oracle dan port test-first. Commits `64d0529`, `71a9c87`, `5851001`, `5ff14a0` menambah client/filter fields, stats interop, rotasi `.1` boundary dan HTTP service/rule fields. Agen melaporkan Go oracle PASS; focused Rust run baru menghasilkan RED yang diharapkan untuk `LogEntry.client_name`/`is_filtered`, memperbaiki dua compile blocker lama dan menghasilkan fixture Rust stats yang dibaca Go dengan PASS. Scope 9 sedang memegang Cargo; parity implementasi dan hasil terbaru belum diverifikasi koordinator.
- Scope 8, branch `s1-base`, WIP source commit `884b3370` dan evidence/map commit `5b5810cc`; lock entry dikomit di `2b7c7652`. fmt, focused tests (15 unit + 6 identity + 3 IP set + 7 storage), clippy `-D warnings`, aarch64, dan Go client oracle (2.172s) PASS untuk source terkini. Review findings close blocking dan dial first address sudah diperbaiki. IpSet core belum punya adapter Linux netfilter; fuzz/differential, full Go map, adapter, dan review ulang masih terbuka. Workspace gate terblokir oleh loopback/UID map.
- Scope 10 tetap tanpa implementasi Rust. Worktree `.worktrees/s1-os` berisi 11 fixed Go oracle cases dan scaffold test-first (checkpoint `c2f4d14b`); oracle PASS, focused Cargo merah belum dibuktikan. Lanjutkan setelah Scope 9 checkpoint.
- Scope 5 transport berjalan lagi pada `.worktrees/s3-dnsproxy` (`bc553a77`); HANDOFF mencatat dukungan DoH3/DoQ/DNSCrypt/stamp sudah ada dan pekerjaan aktual sedang dipetakan. Agen menemukan tes Go yang memastikan sepuluh exchange memakai koneksi QUIC yang sama; Rust saat ini belum mengassert reuse itu. Agen tidak boleh mengubah `Cargo.lock`; full workspace, aarch64, review, benchmark dan integrasi tetap terbuka sampai diverifikasi koordinator.
- Scope 8, 10, 12, dan 13 serta pekerjaan merge/review/integrasi masih terbuka; verifikasi semua status langsung dari worktree sebelum merge. Scope 8 di `.worktrees/s1-base` sudah memiliki WIP `agh-client`, tetapi Linux netfilter adapter, map Go lengkap, fuzz/diff dan review ulang masih terbuka.

## Lingkungan
- RAM 12 GB, 12 thread. Semua cargo lewat `rust/tools/slot.sh`.
- Gate: `sh rust/tools/slot.sh sh rust/tools/gate.sh`. `rootlesskit` host gagal menulis `uid_map`; skrip memakai `unshare -Urnm`, tanpa skip.
- aarch64: `aws-lc-sys` butuh compiler C silang yang belum ada.

## Keputusan yang menunggu pengguna
- CBC di `override_tls_ciphers` (ADR-018).
- Skrip service menjalankan `$(...)`/backtick dari argumen sebagai root, sama seperti Go. Memperketat berarti beda perilaku.

## Perintah pembanding
```bash
P=github.com/AdguardTeam/AdGuardHome/internal/version
go build -trimpath -ldflags "-s -w -X $P.version=v0.108.0-rs.0 -X $P.channel=development -X $P.committime=1766600000" -o bin/agh-go .
go build -o bin/dnsdiff ./rust/oracle/dnsdiff
go build -o bin/goslice ./rust/oracle/goslice
go build -o bin/ageddata ./rust/oracle/ageddata
bin/dnsdiff -a bin/agh-go -b <binary> -n 8000 -par 6
python3 rust/oracle/authdiff.py bin/agh-go <binary>
python3 rust/oracle/netnsdiff.py bin/agh-go <binary>
python3 rust/oracle/installdiff.py bin/agh-go <binary>
rust-anything app replay . --build ./<binary>
python3 rust/bench/bench.py go=bin/agh-go goslice=bin/goslice rust=<binary> --lists both --rounds 5
```
