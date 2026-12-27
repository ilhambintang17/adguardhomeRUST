# Serah terima

Diperbarui 2026-12-27 setelah resume. Posisi, pembagian scope, dan syarat penuh: `../../PROMPT-LANJUT.md`. Status per scope: `MAP.md`. Bukti dan kekurangannya: `REPORT.md`.

## Posisi live
- Checkout utama `rust-rewrite` bersih; perubahan handoff terbaru sudah dikomit. Gate historis dan semua batasan yang belum terbukti tetap tercatat di `REPORT.md`; jangan menganggap pekerjaan worktree sudah tergabung.
- Runtime saat ini menyediakan koordinator + 3 subagent aktif. Slot subagent diputar segera saat agen selesai: A1 Scope 2 `agh-urlfilter` (`s2-urlfilter`), A2 Scope 6 DHCP (`prep-dhcp`), dan A3 Scope 9 querylog/stats (`s1-json`). Semua perintah Cargo lewat `rust/tools/slot.sh`; hanya satu build berat berjalan pada satu waktu.
- A1, branch `s2-urlfilter`, selesai gate `agh-config` pada commits `5073197c` dan `e8baffa`; fixtures, focused tests, fuzz 600 detik (177.021 kasus, 0 beda), fmt, clippy, dan aarch64 PASS. Kini melanjutkan Scope 2 pada crate yang sudah ada. Go oracle/vet/urlfilter tests PASS; contoh ukur RSS per aturan sedang disiapkan, belum dikompilasi atau diukur. Tidak ada build/benchmark sebelum slot eksklusif diberikan.
- A2, branch `prep-dhcp`, commits `a562319e`, `8b3a1725`, `41c53749`. Go oracle 157 tes, targeted DHCP regression, crate tests (3 unit + 32 integration), fmt, clippy, dan aarch64 PASS. Setelah itu oracle menambah 9 subtest untuk opsi wire implisit; focused implicit/explicit Rust tests PASS. Worktree sedang berlanjut dengan perubahan berikutnya; fuzz 600 detik, workspace, veth/namespace, dan remaining map belum tuntas. Perilaku `dhcpsvc` yang tidak dipakai dicatat NOT_APPLICABLE.
- Scope 9 tetap incomplete pada branch `s1-json`, HEAD awal `2473f6a8`; reverse file scan/rotation, HTTP penuh, filter/client lookup/IsFiltered, dan baca silang database masih open. A3 sedang memetakan dan menambah oracle tanpa Cargo.
- Scope 8, branch `s1-base`, WIP source commit `884b3370` dan evidence/map commit `5b5810cc`; lock entry dikomit di `2b7c7652`. fmt, focused tests (15 unit + 6 identity + 3 IP set + 7 storage), clippy `-D warnings`, aarch64, dan Go client oracle (2.172s) PASS untuk source terkini. Review findings close blocking dan dial first address sudah diperbaiki. IpSet core belum punya adapter Linux netfilter; fuzz/differential, full Go map, adapter, dan review ulang masih terbuka. Workspace gate terblokir oleh loopback/UID map.
- Scope 10 tetap tanpa implementasi Rust. Worktree `.worktrees/s1-os` berisi 11 fixed Go oracle cases dan scaffold test-first (checkpoint `c2f4d14b`); oracle PASS, focused Cargo merah belum dibuktikan. Lanjutkan setelah Scope 9 checkpoint.
- Scope 5 DNS transport, config, net/user, filtering, dan scope lain tetap sesuai status historis di bawah/`MAP.md`; verifikasi ulang dari worktree dan commit aktual sebelum merge. Scope 10, 12, dan 13 belum diselesaikan.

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
