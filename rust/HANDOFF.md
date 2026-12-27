# Serah terima

Diperbarui 2026-12-27 setelah resume. Posisi, pembagian scope, dan syarat penuh: `../../PROMPT-LANJUT.md`. Status per scope: `MAP.md`. Bukti dan kekurangannya: `REPORT.md`.

## Posisi live
- Checkout utama `rust-rewrite` bersih; perubahan handoff terbaru sudah dikomit. Gate historis dan semua batasan yang belum terbukti tetap tercatat di `REPORT.md`; jangan menganggap pekerjaan worktree sudah tergabung.
- Runtime saat ini menyediakan koordinator + 3 subagent aktif. Slot subagent sengaja diputar saat agen selesai: A1 `agh-config` (`s2-urlfilter`), A2 DHCP (`prep-dhcp`), dan scope 9 querylog/stats (`s1-json`). Semua perintah Cargo lewat `rust/tools/slot.sh`; hanya satu build berat berjalan pada satu waktu.
- A1, branch `s2-urlfilter`, base commit `cc47c3bb`, punya perubahan reader/scanner/codec dan 13 fixture baru yang belum dikomit. `fixed_cases` PASS setelah memperbaiki BOM refill lookahead pada `check_token_start`; kasus UID type-name dan fixture `-05` kini lulus. Smoke `random_documents` PASS 10.19s, seed `2026122601`, 3.085 kasus, 0 beda. Kampanye diferensial 600 detik sedang berjalan dengan seed yang sama; hasilnya belum boleh dianggap PASS.
- A2, branch `prep-dhcp`, parser commit `7bd510a1` dan map commit `dba2774f` (`wip: map DHCPv6 parser regressions`), worktree bersih. Parser sekarang menangani DUID bertipe, respons luar untuk DUID-EN tanpa MAC, framing TLV bersarang, panjang IA/ORO dan opsi yang dikenal. `rustfmt --check --edition 2024` dan `git diff --check` PASS. Regresi Go-wire, tes crate/workspace, clippy, fuzz 600 detik, namespace/veth, dan aarch64 masih belum dijalankan untuk perubahan terbaru.
- Scope 9, branch `s1-json`, bersih di commit `3d5f85e0`. Go oracle, `cargo fmt --check`, dan focused Rust tests lulus; hasil terakhir 5 tes querylog + 8 tes stats. Cabang masih incomplete: file rotation/search, cap scan 50k, legacy decode, kriteria HTTP, dan baca silang database Go belum terbukti/dituntaskan. Agen melanjutkan port dan oracle statis; jangan klaim scope selesai.
- Scope 8, branch `s1-base`, source WIP commit `83a5f741`, evidence handoff commit `20c4a670`, parity-test WIP `86bf8169`; perubahan `rust/Cargo.lock` tetap milik koordinator. Persisted storage, WHOIS, runtime source/index, dan address processor ada. Latest verified `cargo test -p agh-client` PASS: 13 unit + 6 identity + 4 storage; fmt check dan clippy `-D warnings` PASS. Setelah itu tes ditambah untuk 15 kasus EqualIDs, empat jenis clash, link-local subnet, dan urutan nama; tambahan ini belum diformat/dijalankan. IpSet, differential harness, full Go-test map, review, fuzz, workspace gate, dan aarch64 tetap terbuka.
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
