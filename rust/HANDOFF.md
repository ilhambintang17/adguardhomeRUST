# Serah terima

Diperbarui: 2026-12-26, saat pengguna meminta pause/save sebelum batas pemakaian. Semua subagen dihentikan rapi, semua perubahan di-commit lokal, tidak ada proses tertinggal.
Prompt untuk melanjutkan: `../../PROMPT-LANJUT.md` (dan prompt lanjutan terbaru di jawaban terakhir sesi ini).
Baca file ini dulu, lalu `MAP.md`, `REVIEW-PLAN.md`, `DECISIONS.md`, dan `../../PROMPT.md` (aturan kerja, bagian 7 sampai 13).

## Posisi

Pembaruan 2026-12-26 malam: Scope 1 selesai dan sudah di `rust-rewrite`. Berjalan: `agh-bbolt` (`.worktrees/s-bbolt`), `agh-sys` (`.worktrees/s-sys`), review `agh-dnsmsg` (`.worktrees/s-dnsmsg`, `327f26a2`). Tabel Scope 1 di bawah sudah usang.

Catatan terbuka:
- Satu kali `location_local_tz_env` gagal di run penuh; tidak muncul lagi dalam 23 run. Dugaan (belum terbukti): proses anak membangun oracle menimpa biner induk. Path sudah dibuat unik per proses.
- **Butuh keputusan pengguna:** `agh-os` membuang baris log (dihitung dan dilaporkan) bila antrean 1 MiB penuh dan penulisnya task tokio; Go hanya menahan goroutine. Ini beda yang bisa terlihat pengguna (`PROMPT.md` bagian 11). Baris level Error tetap ditulis langsung.
- `agh-json` butuh Go atau `GOROOT` saat build (`build.rs` menanam zoneinfo Go).

Pembaruan 2026-12-26: Tahap A lolos verifikasi penuh (Go lawan Go 0 beda di 12 skenario; `agh-mut` pada `default` gagal dengan 238 beda). Uji `agh-mut` butuh sekitar 60 detik, jadi jangan dibatasi 55 detik. Tiga agen sedang menyelesaikan Scope 1.

### Tahap A (`rust/REVIEW-PLAN.md` & harness, di `rust-rewrite`)
Semua temuan ADR & harness utama sudah ditulis dan diuji sebagian besar; tinggal verifikasi final satu run penuh `dnsdiff` tanpa interupsi:
- **ADR & MAP selesai:** `ADR-006` diperbarui (jendela 5-byte Go `shortcut.go:66-83` + urutan `match.go:177-193`), `ADR-013` (penerjemah regexp Go RE2), `ADR-014`..`ADR-018` (`h3` + `h3-quinn` + `quinn`, `x509-parser`/`pkcs*`/`sec1`/`rcgen`, `saphyr`, DNSCrypt crypto crates, `rustls` `aws-lc-rs` ML-DSA + penolakan CBC/3DES di `override_tls_ciphers`), `ADR-019` (`goslice` + anggaran CPU M1), dan `MAP.md` (tambah `1b agh-dnsmsg` sebelum Scope 2/3 dan `3b agh-bbolt` sebelum Scope 4).
- **Harness selesai & terverifikasi Go-vs-Go:**
  - `dnsdiff`: perbaiki `denied` & `access` (`timeout` + `silent_udp` cap di `scenario.go`, `client.go`, `main.go`). Run mandiri `denied` & `access` (`n=8000`) lolos **0 beda**. Run 12 skenario Go-vs-Go (`n=8000 -par 6`) sudah meloloskan 6 skenario pertama (`default`, `custom`, `clients`, `protoff`, `nullip`, `stock`, semuanya `diffs=0`) sebelum dihentikan saat pause; tinggal jalankan 1x penuh sampai selesai + verifikasi `bin/agh-mut` gagal. (`bin/agh-mut` teruji gagal di `default` `n=2000` dengan banyak `DIFF` ID TCP/DoT).
  - `rust/oracle/authdiff.py`: 16 langkah (login, cookie, `sessions.db` lintas restart, logout, rate limit 429) lolos **16/16, 0 beda**.
  - `rust/oracle/netnsdiff.py`: `bind_hosts: ["0.0.0.0", "::"]` + IP sumber balasan UDP di namespace lolos **7/7, 0 beda**.
  - `rust/oracle/installdiff.py`: ditambah fallback `rootlesskit unshare -nm` (Ubuntu AppArmor `kernel.apparmor_restrict_unprivileged_userns = 1` memblokir `unshare -rnm` langsung) dan lolos **470 langkah, 0 beda**.
  - `rust/oracle/ageddata/main.go` (`bin/ageddata`): teruji menghasilkan `stats.db` multi-hari + `querylog.json` & `.1`.
  - `rust/oracle/goslice/main.go` (`bin/goslice`): dikompilasi sebagai pembanding Go irisan tipis M1 (`urlfilter` + `dnsproxy` saja). Belum di-benchmark terhadap `bin/agh-go`.
- **Target toolchain terpasang:** `aarch64-unknown-linux-gnu` sudah terpasang di toolchain `1.97`.

### Tahap B (Scope 1 di 3 worktree, masih `wip:`, belum di-merge ke `rust-rewrite`)

| Branch & crate | Commit | Sudah jalan (teramati) | Merah / tersisa |
|---|---|---|---|
| `s1-base`, `agh-base` | `b2fdb60a` | `bytestring`, `error`, `quote`, `strconv`, `duration`, `lower`, `netip`, `idna`, `netutil`, `url` (unit + oracle 1,173 jt acak 0 beda). `mathutil`, `stringutil`, `validate`, `container`, `hostsfile` ditulis & lolos 51 unit test + oracle Go terkompilasi | Belum ada `tests/ops/` Rust untuk 5 modul baru (`mathutil`, `stringutil`, `validate`, `container`, `hostsfile`), `KNOWN_BUGS.md`, fuzz 10 menit penuh (`AGH_FUZZ_SECS=600`), dan cek akhir clippy/workspace/aarch64 |
| `s1-json`, `agh-json` | `d9305230` | Fix `nddd` (`GoSlice` spare capacity + `found.tsv`), fix clippy `module_inception`, tambah `oracle/schedule/main.go` + `tests/{schedule,stdlib}.rs` (10/10 `schedule`, 13/13 `stdlib`). `fmt --check` & `clippy -D warnings` lolos. Run 45s sebelum `schedule` lolos 7.003 tetap + 2,705 jt acak 0 beda | Fuzz 10 menit penuh (`AGH_FUZZ_SECS=600`) dihentikan saat pause; `KNOWN_BUGS.md` belum diisi; cek final `cargo test --workspace` & `aarch64` sesudah fuzz |
| `s1-os`, `agh-os` | `7cc6f600` | Fix 2 beda `renameio`, fix `arpdb`, `log_lines`, `version` >9999y, `log::format` raw prefix bytes (45 tetap + 57.000 acak = 0 beda pada op lama). Verifikasi `bin/agh-go` menulis log default ke **stderr**. Tambah op baru (`rdns`, `is_openwrt`, `limited_reader`, `http_log`, `syslog`) | Run terakhir `oracle` **MERAH**: bug di `src/rdns.rs` (buang `host`/`ttl` saat `err != nil`, beda dengan `internal/rdns/rdns.go`) + tabrakan `etc/release` file vs dir di generator `random_openwrt` (`tests/ops/files.rs`). Belum port tes Go, fuzz 10 menit, `KNOWN_BUGS.md`, clippy/aarch64 akhir |

Rincian tiap crate ada di `.worktrees/<branch>/rust/crates/<crate>/HANDOFF.md`.

## Langkah berikutnya (urut)

1. **Verifikasi akhir Tahap A (cepat, di `rust-rewrite`):**
   - Jalankan tanpa interupsi:
     `bin/dnsdiff -a bin/agh-go -b bin/agh-go -n 8000 -par 6` (harus `total diffs 0` di semua 12 skenario).
     `timeout 55 bin/dnsdiff -a bin/agh-go -b bin/agh-mut -s default -n 2000 -seq 200 -bad 200 -api=false` (harus exit != 0 dengan diff TCP/DoT).
2. **Selesaikan Scope 1 paralel (maksimal 3 penulis di worktree masing-masing, `CARGO_BUILD_JOBS=3`):**
   - Lanjutkan `s1-base`, `s1-json`, `s1-os` dari `HANDOFF.md` masing-masing sampai semua lolos 10 langkah (`AGH_FUZZ_SECS=600`, `fmt`, `clippy -D warnings`, `test --workspace`, `aarch64`, `KNOWN_BUGS.md`).
3. **Review & merge Scope 1:**
   - Jalankan agen reviewer terpisah (read-only) untuk `agh-base`, `agh-json`, `agh-os`.
   - Merge ke `rust-rewrite` berurutan: `s1-base`, lalu `s1-json`, lalu `s1-os` (gabungkan `KNOWN_BUGS.md`). Sesudah tiap merge, jalankan `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=3 cargo test --workspace` di `rust-rewrite`.
   - Perbarui `rust/MAP.md`, `rust/features.done`, jalankan `python3 rust/tools/features.py`.
4. **Tahap C (`1b agh-dnsmsg`, lalu Scope 2, 3, 11 paralel):**
   - Selesaikan & merge `agh-dnsmsg` dulu (memakai `rust-rewrite` + `agh-base`).
   - Buat worktree/branch baru untuk Scope 2 (`agh-urlfilter`), Scope 3 (`agh-dnsproxy`), Scope 11 (`agh-sys`) paralel maksimal 3 agen penulis.
5. **M1 -> `3b agh-bbolt` -> Scope 4 -> Scope 5,6,7 paralel -> Scope 8,9,10 -> Scope 12 -> Scope 13:**
   - Benchmark M1 (`agh-slice` vs `bin/goslice` dan `bin/agh-go`) sendirian tanpa build/tes lain dengan `python3 rust/bench/bench.py`.
   - Teruskan sampai semua syarat di `PROMPT.md` bagian 9 terbukti di `rust/REPORT.md`.

## Catatan lingkungan & utang harness

- `kernel.apparmor_restrict_unprivileged_userns = 1` memblokir `unshare -rnm` langsung; `installdiff.py` dan `netnsdiff.py` otomatis memakai `rootlesskit unshare -nm` (sudah teruji jalan tanpa `sudo`). Pakai pola yang sama untuk uji DHCPv4/v6 veth namespace di Scope 6.
- Utang harness yang ditutup saat Scope relevan tiba: `fastest_addr` (`dnsdiff`), `safebrowsing`/`parental` (mock/stub lokal di Scope 7/10), `ipset` (uji namespace netlink/mock di Scope 8).
- Jangan jalankan binary Go dengan `--update`, `POST /control/update`, `autofix`, atau `set_static_ip`.

## Perintah

Semua perintah dijalankan dari akar `adguardhome-rs/`.

```bash
export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=3

# Tes Rust
(cd rust && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace)

# Bangun pembanding Go
P=github.com/AdguardTeam/AdGuardHome/internal/version
go build -trimpath -ldflags "-s -w -X $P.version=v0.108.0-rs.0 -X $P.channel=development -X $P.committime=1766600000" -o bin/agh-go .
go build -o bin/dnsdiff ./rust/oracle/dnsdiff
go build -o bin/goslice ./rust/oracle/goslice
go build -o bin/ageddata ./rust/oracle/ageddata

# Uji DNS, auth, namespace, instalasi, HTTP, benchmark
bin/dnsdiff -a bin/agh-go -b <binary> -n 8000 -par 6
python3 rust/oracle/authdiff.py bin/agh-go <binary>
python3 rust/oracle/netnsdiff.py bin/agh-go <binary>
python3 rust/oracle/installdiff.py bin/agh-go <binary>
rust-anything app replay . --build ./<binary>
python3 rust/bench/bench.py go=bin/agh-go goslice=bin/goslice rust=<binary> --lists both
```
