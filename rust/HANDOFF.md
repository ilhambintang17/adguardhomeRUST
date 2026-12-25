# Serah terima

Diperbarui: 2026-12-25, saat pengguna hampir kena batas pemakaian. Semua agen sudah berhenti dan semua pekerjaan sudah di-commit.
Prompt untuk melanjutkan: `../../PROMPT-LANJUT.md`.
Baca file ini dulu, lalu `MAP.md`, `REVIEW-PLAN.md`, `DECISIONS.md`, dan `../../PROMPT.md` (aturan kerja, bagian 7 sampai 13).

## Posisi

Fase 0 selesai, kecuali sisa temuan di `REVIEW-PLAN.md`. Scope 1 setengah jalan di tiga worktree. Belum ada kode port di `rust-rewrite`.

| Branch dan crate | Commit | Sudah jalan | Merah atau belum |
|---|---|---|---|
| `s1-base`, `agh-base` | `09bcf347` | `error`, `quote`, `strconv`, `duration`, `netip`, `lower`, `bytestring`, `idna`, `netutil`; 4,7 juta kasus acak tanpa beda | `url` ditulis tetapi tidak diuji. `validate`, `container`, `stringutil`, `mathutil`, `hostsfile` belum ada. Fuzz 10 menit belum lolos |
| `s1-json`, `agh-json` | `51ab9e04` | decoder, encoder, `json_struct!`; 6.999 kasus tetap sama, termasuk 106 error dari server asli | satu beda saat beberapa nilai didecode ke variabel yang sama; clippy gagal pada nama modul tes; oracle `schedule` belum ada |
| `s1-os`, `agh-os` | `e0fbd114` | semua modul ditulis dan bisa dikompilasi; 43 dari 45 kasus tetap sama | dua beda di `renameio`; log, cache, ARP, dan lainnya belum dibandingkan; `watcher`, `rdns`, `signal`, syslog tanpa tes |

Angka di tabel berasal dari laporan agen dan belum kuulang. Rincian tiap crate ada di `.worktrees/<branch>/rust/crates/<crate>/HANDOFF.md`.

## Harness `dnsdiff`

- Skenario sekarang berisi perubahan terhadap `base.yaml`. Fase: berurutan, API, paralel, paket rusak, pipelining, burst, live, restart silang.
- Go lawan Go, 8.000 query: 11 dari 12 skenario 0 beda.
- **Merah:** `denied` tidak selesai dalam 55 detik. Dugaan, belum diperiksa: query dari klien yang ditolak tidak dijawab, dan masing-masing menunggu timeout 500 ms. Kurangi query dari alamat yang ditolak atau perpendek timeout-nya.
- `bin/agh-mut` lawan Go pada `default`: 400 beda sebelum batas 55 detik, di TCP dan DoT. Harness lama meloloskannya. Cacat lain dari binary itu belum dilihat satu per satu.

## Langkah berikutnya

1. Perbaiki `denied`, lalu ulangi uji `bin/agh-mut`.
2. Ubah ADR dan `MAP.md` sesuai temuan 3, 8, 9, 12, dan 14 di `REVIEW-PLAN.md`.
3. Lanjutkan tiga penulis scope 1. Kalau agen lama tidak bisa dilanjutkan, buat agen baru yang membaca `rust/AGENTS.md` dan `HANDOFF.md` crate-nya. `s1-base` lebih dulu, karena dua crate lain memakainya.
4. Ulangi tes tiap crate, minta review dari agen yang tidak menulisnya, lalu merge ke `rust-rewrite`: `s1-base`, `s1-json`, `s1-os`.
5. Perbarui `MAP.md` dan `features.done`, jalankan `rust/tools/features.py`.
6. Kerjakan `agh-dnsmsg` dulu, baru scope 2, 3, dan 11 secara paralel, kemudian M1.

## Utang harness

- `authdiff.py` untuk login, cookie, dan `sessions.db`.
- `stats.db` dan `querylog.json` lama, untuk rotasi dan kedaluwarsa.
- DHCP dan `bind_hosts` 0.0.0.0. `unshare -rnm` jalan tanpa `sudo` di mesin ini, jadi pakai namespace dengan pasangan veth.
- Log default Go keluar ke stderr menurut kode, bukan stdout. Belum dicek dengan binary.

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
bin/dnsdiff -a bin/agh-go -b <binary> -n 8000 -par 6

# Uji alur instalasi (namespace sendiri, tanpa sudo)
python3 rust/oracle/installdiff.py bin/agh-go <binary>

# Uji HTTP
rust-anything app replay . --build ./<binary>

# Benchmark
python3 rust/bench/bench.py go=bin/agh-go rust=<binary> --lists both
```

Jangan jalankan binary Go dengan `--update`, `POST /control/update`, `autofix`, atau `set_static_ip`. Semuanya mengubah mesin ini.
