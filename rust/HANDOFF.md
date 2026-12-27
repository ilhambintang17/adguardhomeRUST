# Serah terima

Diperbarui 2026-12-27 setelah resume. Posisi, pembagian scope, dan syarat penuh: `../../PROMPT-LANJUT.md`. Status per scope: `MAP.md`. Bukti dan kekurangannya: `REPORT.md`.

## Posisi
- Branch utama `rust-rewrite` di `4399a18a`, tanpa push. Gate historis terakhir di branch gabungan: 249 lulus, 1 ignored; ulangi tes gabungan sesudah merge berikutnya.
- Tiga subagent aktif: A1 `agh-config` di `.worktrees/s2-urlfilter`, A2 `agh-net`+`agh-user` di `.worktrees/s5-dnscrypt`, A3 transport DNS di `.worktrees/s3-dnsproxy`. Runtime alat saat ini hanya menyediakan 4 slot total termasuk koordinator, sehingga maksimum 3 subagent dapat berjalan bersama; putar agen saat slot kosong. `PROMPT-LANJUT.md` tetap mencatat permintaan 10 agen.
- Worktree `prep-dhcp` berisi WIP `agh-dhcp`, commit terakhir `4ea4eb2d`: storage silang `leases.json` dan validasi DHCPv4 dasar. Empat tes target + clippy lulus di worktree; belum direview, belum di-merge, dan scope 6 belum selesai.
- WIP lain masih kotor dan belum direview/merge. A1 memperbaiki BOM YAML/invalid UTF-8 dan akan menjalankan fuzz 600 detik. A2 mengerjakan temuan X.509/password/session, dengan fuzz TLS 600 detik aktif. A3 menulis DoH3/DoQ/DNSCrypt transport; dependency fetch baru berhasil, sehingga perubahan transport belum diverifikasi ulang setelah unduhan.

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
