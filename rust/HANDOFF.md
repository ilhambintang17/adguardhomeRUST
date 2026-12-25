# Serah terima

Diperbarui: 2026-12-25 23:27. Baca file ini dulu, lalu `MAP.md`, `DECISIONS.md`, dan `../../PROMPT.md` (aturan kerja, bagian 7 sampai 13).

## Posisi

- Fase 0 selesai: rekaman HTTP (1.156 kasus), harness `dnsdiff`, baseline Go, matriks fitur, keputusan, dan workspace Cargo.
- Scope 1 berjalan di tiga worktree. Satu agen penulis memegang satu crate.

| Worktree | Branch | Crate |
|---|---|---|
| `.worktrees/s1-base` | `s1-base` | `agh-base` |
| `.worktrees/s1-json` | `s1-json` | `agh-json` |
| `.worktrees/s1-os` | `s1-os` | `agh-os` |

`agh-json` dan `agh-os` memakai `agh-base`, jadi gabungkan `s1-base` lebih dulu.

## Yang sedang merah

Belum ada. Kode port belum masuk ke `rust-rewrite`.

## Langkah berikutnya

1. Tunggu atau lanjutkan ketiga agen. Periksa `git log s1-base s1-json s1-os`.
2. Jalankan ulang tes setiap crate, minta review dari agen yang tidak menulisnya, lalu merge ke `rust-rewrite`.
3. Perbarui `MAP.md` dan `features.done`, jalankan `rust/tools/features.py`.
4. Lanjut ke scope 2, 3, dan 11 secara paralel, kemudian benchmark M1.

## Utang harness

- Alur instalasi (`/control/install/*`) belum punya uji diferensial.
- `pending_requests` dimatikan di semua skenario `dnsdiff`, jadi perlu tes sendiri.
- Baseline DoT, DoH, dan daftar filter nyata belum diukur. Kerjakan bersama M1.
- Uji DHCP butuh network namespace atau Docker. Daemon Docker mati, dan menyalakannya mungkin butuh `sudo`, jadi tanya pengguna dulu.

## Perintah

Semua perintah dijalankan dari akar `adguardhome-rs/`.

```bash
# Tes Rust
(cd rust && RUSTUP_TOOLCHAIN=1.97 cargo test --workspace)

# Bangun ulang pembanding Go
P=github.com/AdguardTeam/AdGuardHome/internal/version
go build -trimpath -ldflags "-s -w -X $P.version=v0.108.0-rs.0 -X $P.channel=development -X $P.committime=1766600000" -o bin/agh-go .
go build -o bin/dnsdiff ./rust/oracle/dnsdiff

# Uji DNS: Go melawan binary uji
bin/dnsdiff -a bin/agh-go -b <binary> -s all

# Uji HTTP
rust-anything app replay . --build ./<binary>

# Benchmark
DUR=2s ../bench/run.sh ../Adguardhome <binary>
```

Jangan jalankan binary Go dengan `--update`, `POST /control/update`, `autofix`, atau `set_static_ip`. Semuanya mengubah mesin ini.
