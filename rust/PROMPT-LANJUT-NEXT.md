# Prompt lanjutan: rewrite core AdGuard Home dari Go ke Rust

## Tugas
Lanjutkan sampai semua kotak `rust/REPORT.md` dan `../PROMPT.md` §9 terbukti. Jangan berhenti sesudah satu scope atau laporan agen. Jangan ulangi Fase 0, jangan buat worktree atau folder kerja baru, jangan tulis ulang crate yang sudah ada. Maksimal **3 subagent aktif** di luar koordinator. Katakan "selesai" hanya kalau semua terbukti.

Repo: `/home/atomic/Documents/Tools/adguardrust/adguardhome-rs`, branch `rust-rewrite`. Go asli di `../Adguardhome` hanya dibaca.

Baca berurutan: `rust/HANDOFF.md`, `rust/MAP.md`, `rust/REPORT.md`, file ini, `../PROMPT.md` §§3, 5, 6, 8–13, lalu `rust/DECISIONS.md`, `rust/GLOSSARY.md`, `rust/AGENTS.md`, `rust/REVIEW-PLAN.md`, `rust/KNOWN_BUGS.md`, dan HANDOFF crate/oracle yang disentuh. Cek git live sebelum memakai hash di bawah.

## Aturan kerja
- Perintah shell diawali `rtk` (lihat `~/.codex/RTK.md`). CodeGraph sebelum grep. Context7 sebelum memakai crate baru.
- `export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2`. RAM 12 GB. Benchmark selalu sendirian.
- TMPDIR unik di `rust/target`, bersihkan sesudahnya. Hanya 127.0.0.1 dan port tinggi.
- Tanpa sudo, push, install service, ubah jaringan mesin, flag pelonggar, `--update`, `POST /control/update`, `autofix`, `set_static_ip`. Commit lokal boleh, tanpa baris atribusi.
- Jangan ubah `Adguardhome/`, `client_v2/`, `rust/app-cases/`. Jangan lemahkan tes atau edit rekaman.
- Penulis dan reviewer harus agen berbeda. Satu penulis per crate. Koordinator memegang main, merge, `Cargo.lock`, `KNOWN_BUGS.md`, benchmark, laporan.
- Tes workspace: `sh rust/target/coord/gate.sh`. Skrip ini memakai adapter `unshare -Urnm` karena `rootlesskit` host gagal menulis `uid_map`. Kalau `rust/target` sudah dibersihkan, buat lagi: shim bernama `rootlesskit` yang menerima `unshare -nm CMD` lalu `exec unshare -Urnm CMD`, taruh di PATH. Jangan pakai `AGH_SKIP_NAMESPACE_TESTS`.

## Posisi (2026-12-27, saat pengguna minta berhenti)
Semua subagent dan job dihentikan. Semua worktree bersih, tidak ada proses tertinggal.

**Sudah di `rust-rewrite`** (gate terakhir 249 lulus, 1 ignored; fmt bersih): scope 0, 1, 1b, 11, 3b, 2, 3, DNSCrypt, M1, dan empat cabang oracle (harness, config, runtime, DHCP).
- **M1 LULUS**: 5 putaran, dua daftar filter, 0 kegagalan gate lawan `agh-go` dan `goslice` (`rust/bench/results/m1-642c7b30.md`). Irisan tanpa querylog/statistik/API, jadi performa wajib diukur ulang di binary lengkap.
- Fuzz 600 s `agh-os` dan `agh-sys` diulang: 0 beda.
- `features.py`: 0/447. Tanda hanya boleh diisi kalau binary aplikasi membuktikannya.

**Belum di-merge (Scope 4):**

| Worktree | Branch/HEAD | Isi | Status |
|---|---|---|---|
| `.worktrees/s2-urlfilter` | `s2-urlfilter` `dd58564c` | `agh-config` (+ oracle `load.go`) | penulis dihentikan sebelum melapor |
| `.worktrees/s5-dnscrypt` | `s5-dnscrypt` `f41706c1` | `agh-net`, `agh-user` | sudah direview, temuan belum diperbaiki |

### 1. Selesaikan `agh-config`
`cargo test -p agh-config` lulus (9 tes) saat dicek koordinator. Belum ada laporan: fuzz diferensial ≥10 menit, clippy, fmt, aarch64 belum terbukti. YAML di-port sendiri dari `go.yaml.in/yaml/v4` (`src/yaml`), menyimpang dari ADR-016 (saphyr) dengan alasan di HANDOFF crate. Tugas: cek kelengkapan terhadap `rust/oracle/config/GO-TEST-MAP.md` dan skema 0–35, jalankan semua gate dan fuzz (`AGH_FUZZ_SECS=600`), catat ADR pengganti ADR-016, lalu **review independen** (belum pernah), termasuk pemeriksaan bahwa commitnya tidak memuat apa pun di luar tugas (kerja agen yang dihentikan belum diperiksa).

### 2. Perbaiki `agh-net` / `agh-user` (tanpa P1; test dulu)
1. `agh-net/src/tls/verify.rs:31-40`: blok CERTIFICATE ber-header PEM dipercaya; Go `AppendCertsFromPEM` melewatinya.
2. `agh-user/src/password.rs:106-108`: hash `$2$10$...` + 1 byte ekor (len 60) dan minor byte NUL: Go menerima, Rust menolak.
3. `agh-net/src/staticip.rs:56`: baris ≥64 KiB sesudah `static ip_address` di dhcpcd.conf: Go true, Rust error.
4. Port cek x509 yang belum ada (name constraint email/URI `x509.rs:806` dan `verify.rs:495`, policy constraint, distrusted SPKI): Rust tidak boleh menerima yang ditolak Go.
5. `verify.rs:360`: NotAfter+0,5 s harus expired.
6. Private key dan token sesi muncul di `Debug` (`tls/mod.rs:100,:135`, `agh-user/src/session.rs:36`).
7. `tls/manager.rs:260`: `shutdown` harus memanggil `watcher.shutdown()`.
8. Tambah vektor tanda tangan negatif (r=0, s=n, padding PKCS1 rusak, byte ekor), tes `set_static_ip` pada file sementara saja, port `ParseBootstraps` dan `UpstreamHTTPVersions` kalau milik paket ini.

Verifikasi RSA/ECDSA ditulis sendiri di atas `num-bigint`. Reviewer tidak menemukan bug penerima tanda tangan palsu; `aws-lc-rs` tidak bisa menyamai perilaku Go, jadi dipertahankan. Kode kedua crate ditulis sebelum tesnya (siklus test-first tidak dijalankan). Sesudah perbaikan: re-review, lalu merge satu per satu dengan gate di antaranya, rekonsiliasi `Cargo.lock`, perbarui MAP/HANDOFF/REPORT.

## Urutan sesudah Scope 4
- **Scope 5** `agh-dnsproxy`: DoT dan DoH h1/h2 sudah ada (dari M1); sisa DoH3, DoQ, DNSCrypt server terpasang, stamp `sdns://`. CBC di `override_tls_ciphers`: tanya pengguna (ADR-018).
- **Scope 6** `agh-dhcp`: tiru `dhcpd` lama, bukan `dhcpsvc` (aplikasi Go hanya menjalankan `dhcpd`). Perilaku janggal dipertahankan: DECLINE membalas ACK lease baru, lease statis di luar rentang memblokir RangeStart, pool penuh NAK, RELEASE tak dikenal ACK. Oracle `rust/oracle/dhcp` (`go test -overlay`). Uji di namespace/veth. `CheckOtherDHCP` milik scope ini.
- **Scope 7** `agh-filtering`. **Scope 8** `agh-client`. **Scope 9** `agh-querylog`, `agh-stats`. **Scope 10** `agh-dnsforward` satu pemilik, sembilan tahap (`internal/dnsforward/requesthandler.go:33`). Golden oracle runtime di `rust/oracle/*/golden.jsonl`; port Rust harus memakai normalisasi di `rust/spec/runtime.md`.
- Wajib diuji di Scope 10 (irisan M1 belum menirunya): `$client` dan tag klien, filter balasan upstream (CNAME dan IP), `$dnsrewrite`, ANY → NOTIMP (`refuse_any`), canary `use-application-dns.net`, `healthcheck.adguardhome.test`, DDR, /etc/hosts, user_rules, mode blokir selain default.
- **Scope 12** `agh-home` (mux sesuai ADR-003; 3 penulis: auth/install/profile; DNS/filter/klien API; querylog/stats/DHCP/TLS/CLI/sinyal/frontend). Naikkan RLIMIT_NOFILE seperti Go.
- **Scope 13** integrasi: dnsdiff ≥1 juta query semua protokol, app replay + gate tanpa flag pelonggar, install/auth/netns diff, migrasi dan data dua arah, Playwright, DHCP di namespace, fuzz 1 jam per parser, soak 2 jam, fmt/clippy/test/deny/audit, aarch64, binary mandiri, benchmark final ≥5 putaran.

## Catatan teknis
- Benchmark: server dipin `taskset -c 0-5` lewat skrip pembungkus per binary, pembangkit beban `taskset -c 6-11`, `rust/bench/bench.py` tidak diubah.
- aarch64: sejak M1, dependensi TLS (`aws-lc-sys`) butuh compiler C silang yang tidak ada di mesin ini; agen memakai clang + header shim, itu hanya memeriksa kode Rust. Selesaikan sebelum gate akhir (tanpa sudo, atau tanya pengguna).
- `dhcp`/`runtime` oracle sesudah perbaikan belum direview ulang; review bersama port Rust-nya.
- Menunggu keputusan pengguna: CBC (ADR-018); pengetatan quoting skrip service `agh-sys`.

Kalau pengguna minta stop: hentikan subagent, commit lokal yang kotor, perbarui HANDOFF/MAP/REPORT, pastikan tidak ada proses tertinggal.
