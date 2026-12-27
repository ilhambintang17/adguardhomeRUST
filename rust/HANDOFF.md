# Serah terima

Diperbarui 2026-12-27 setelah resume. Posisi, pembagian scope, dan syarat penuh: `../../PROMPT-LANJUT.md`. Status per scope: `MAP.md`. Bukti dan kekurangannya: `REPORT.md`.

## Posisi live
- Checkout utama `rust-rewrite` bersih; perubahan handoff terbaru sudah dikomit. Gate historis dan semua batasan yang belum terbukti tetap tercatat di `REPORT.md`; jangan menganggap pekerjaan worktree sudah tergabung.
- Runtime saat ini menyediakan koordinator + 3 subagent aktif. Slot subagent diputar segera saat agen selesai: A1 `agh-config` (`s2-urlfilter`), A2 DHCP (`prep-dhcp`), dan Scope 10 `agh-dnsforward` (`s1-os`). Semua perintah Cargo lewat `rust/tools/slot.sh`; hanya satu build berat berjalan pada satu waktu.
- A1, branch `s2-urlfilter`, commits `5073197c` dan `e8baffa`. Fixtures, focused `agh-config` (4 unit + 5 oracle), fuzz diferensial 600 detik dengan seed `2026122601` (177.021 kasus, 0 beda), fmt, clippy `-D warnings`, dan aarch64 PASS. Workspace test dengan GOCACHE lokal masih gagal pada 7 tes `agh-dnscrypt` karena sandbox menolak koneksi loopback. `rootlesskit unshare -nm` gagal sebelum tes karena `newuidmap` tidak dapat menulis `uid_map` (`Operation not permitted`); tidak ada tes yang di-skip atau dilonggarkan. Worktree bersih; review independen masih diperlukan.
- A2, branch `prep-dhcp`, checkpoint terbaru commit `7b07903c`; worktree kini dirty dengan perubahan parser, oracle, map, dan tes service DHCP. Tes Go oracle sebelumnya PASS 153 tes. Ia sedang membatasi port ke perilaku `internal/dhcpd` yang benar-benar dipakai aplikasi; DHCPv6 `dhcpsvc` yang tidak dipakai dicatat NOT_APPLICABLE. Cargo, clippy, fuzz, namespace/veth, dan aarch64 untuk perubahan terbaru belum lulus.
- Scope 9 tetap incomplete pada branch `s1-json` (checkpoint sebelumnya `4beac8cc`); 5 tes querylog + 8 tes stats pernah lulus sebelum perubahan terbaru, tetapi reverse file scan/rotation, HTTP penuh, filter/client lookup, dan baca silang database belum dituntaskan atau diverifikasi. Agen yang sama kini mengerjakan Scope 10 di worktree `.worktrees/s1-os`, branch `s1-os`, checkpoint `f604026f`: oracle baru kini punya 10 kasus dan `go test ./rust/oracle/dnsforward` PASS memakai TMPDIR/GOCACHE lokal. Port Rust belum dimulai, Cargo belum dijalankan.
- Scope 8, branch `s1-base`, WIP source commit `85818e4f` dan evidence/map commit `7f5a889b`; perubahan `rust/Cargo.lock` tetap milik koordinator. `cargo fmt --all -- --check`, focused `agh-client` (13 unit + 6 identity + 3 IP set + 7 storage), clippy `-D warnings`, aarch64, dan `go test -count=1 ./rust/oracle/client` (2.189s) PASS. IpSet core belum punya adapter Linux netfilter. Workspace gate terblokir oleh sandbox loopback; rootless namespace juga gagal `uid_map`. Differential harness/fuzz 600 detik, adapter platform, full Go-test map, dan review tetap terbuka.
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
