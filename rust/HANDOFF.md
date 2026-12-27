# Serah terima

Diperbarui 2026-12-27 setelah resume. Posisi, pembagian scope, dan syarat penuh: `../../PROMPT-LANJUT.md`. Status per scope: `MAP.md`. Bukti dan kekurangannya: `REPORT.md`.

## Posisi
- Branch utama `rust-rewrite` di `1a6aeec6`, tanpa push. Gate historis terakhir di branch gabungan: 249 lulus, 1 ignored; ulangi tes gabungan sesudah merge berikutnya.
- Tiga subagent aktif (runtime maksimum 4 total termasuk koordinator): A1 `agh-config` di `.worktrees/s2-urlfilter`; A2 lanjut Scope 6 DHCP di worktree lama `.worktrees/prep-dhcp`; A3 Scope 5 transport DNS di `.worktrees/s3-dnsproxy`. `PROMPT-LANJUT.md` tetap meminta 10, tetapi runtime hanya mengizinkan 3 anak bersamaan; isi slot kosong dengan rotasi.
- A1 WIP commit `cc47c3b` di `.worktrees/s2-urlfilter`; fixture `!!binary` mengikuti perilaku Go YAML v4 dan tes targeted malformed UTF-8 lulus. `fmt` dan workspace clippy lulus. Workspace oracle masih gagal di `fixed_cases` (40 perbedaan operasi) dan `random_documents` (12); ia lanjut menyamakan precedence parser. Belum ada fuzz 600 detik.
- A2 WIP commit `835dee7` di `.worktrees/prep-dhcp` setelah merge `rust-rewrite` `379b7d45`, mempertahankan empat WIP DHCP lama. Lease DB, validasi DHCPv4 dasar, DHCPv4 DISCOVER, padding payload 300-byte dan tes lease lulus (7 Rust tests); kini menghubungkan state ke runtime protokol publik. Go suite 706 lulus. Namespace preflight `rootlesskit unshare -nm true` terblokir `Operation not permitted` saat start child; tanpa sudo atau perubahan jaringan host.
- A3 commit WIP `ab35c546` di `.worktrees/s3-dnsproxy`: DoH3/DoQ/0-RTT; crate tests 31/31, fmt, clippy, dan fuzz 600 detik seed `2026122606` (15.288 skrip, 0 beda, 601,67s) lulus. Workspace test berhenti pada tes loopback `agh-sys` akibat sandbox, dan aarch64 terblokir karena `aarch64-linux-gnu-gcc` tidak ada. Follow-up aktif untuk race winner DoH, custom bootstrap resolver, dan parity error alamat.
- Scope 7 di `.worktrees/prep-runtime`, WIP commit `2562188d`, belum merge; hanya perubahan coordinator `rust/Cargo.lock` tersisa di worktree. `agh-filtering` punya 16 unit + 3 integration test; smoke 10 detik 4.762/0 dan fuzz 600 detik seed `2026122601` 260.364/0 (600,01s). fmt, clippy `-D warnings`, crate test, dan aarch64 crate check lulus. Hashprefix/cache, katalog service, update/caching Safe Search, rule storage, full Go-test map, workspace gate, dan review terbaru masih terbuka.
- Scope 4 `agh-net`/`agh-user` tetap WIP unmerged di `.worktrees/s5-dnscrypt` (head `76466e2e`, working tree bersih). Reviewer mengonfirmasi satu temuan sebelumnya false positive; gate akhir, review independen menyeluruh, dan merge belum terbukti.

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
