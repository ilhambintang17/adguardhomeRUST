# Lanjutkan rewrite AdGuard Home dari Go ke Rust sampai terverifikasi

Mulai sekarang. Kerjakan hingga seluruh syarat penerimaan di bawah ini terbukti di `rust/REPORT.md`. Lanjutkan dari commit yang sudah tersimpan. Pertahankan crate dan tes yang sudah ada. **Gunakan maksimal lima subagen aktif sekaligus**, di luar koordinator (Slot A–E). Tetap batasi maksimal 3–4 proses build/fuzz Rust bersamaan dengan `CARGO_BUILD_JOBS=2` (pakai 1–2 slot lainnya untuk reviewer read-only, oracle Go, atau harness agar aman di RAM 12 GB). Instruksi ini menggantikan pembatasan 3 subagen sebelumnya.

## 1. Repo dan aturan yang harus dibaca

- Repo kerja `/home/atomic/Documents/Tools/adguardrust/adguardhome-rs`, branch utama `rust-rewrite`. Semua path di bawah dihitung dari sini. Gunakan checkout dan worktree yang sudah ada. Buat worktree tambahan di `.worktrees/` dalam repo yang sama hanya untuk scope baru.
- Sumber pembanding Go asli `/home/atomic/Documents/Tools/adguardrust/Adguardhome`, commit `36a05268`. Perlakukan sebagai baca saja. Di repo kerja, pertahankan kode Go asli, `client_v2/`, dan rekaman `rust/app-cases`. Kode Go tambahan masuk ke `rust/oracle/`.
- Baca `rust/HANDOFF.md`, `rust/MAP.md`, `../PROMPT.md` bagian 3, 5, 6, 8–13, `rust/DECISIONS.md`, `rust/GLOSSARY.md`, `rust/AGENTS.md`, `rust/REVIEW-PLAN.md`, dan `rust/REPORT.md`. Baca `HANDOFF.md` crate di **worktree cabangnya** sebelum mengerjakannya. Repo dan bukti tes terbaru mengalahkan catatan lama. Pakai CodeGraph lebih dulu jika repo terindeks, dan RTK sesuai `/home/atomic/.codex/RTK.md`.
- Fase 0 sudah dikerjakan. Mulai dengan `git status --short --branch`, `git worktree list`, dan `git log --oneline -5` pada branch terkait. Dari `rust/`, ekspor `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2` lalu jalankan `cargo test --workspace`. Laporkan ringkas dan langsung kerjakan scope yang bisa maju.

## 2. Posisi tersimpan, 2026-12-27 WIB

Kode terakhir yang tergabung di branch utama sebelum commit serah terima berada di `rust-rewrite` (`ad66b47d` + commit handoff ini). Scope 0, 1, 1b, dan 11 sudah tergabung. Periksa worktree berikut sebelum mengubah apa pun.

| Branch dan commit | Isi | Langkah lanjut dan batas bukti |
|---|---|---|
| `s-bbolt` `cd2cfe78` | Perbaikan `aa89592f`, guard ID transaksi `2734430f`, dan **lolos 600s `scripts_same_as_go`** (`567` file, `1.203.595` baris skrip, seed `2026122601`, `0` beda, `602.19s`). | Jalankan `gob decode_same_as_go` 600s penuh (sempat terhenti ~3m56s saat stop), verifikasi ulang `real_stats_db`, audit kesetaraan tes `bbolt@v1.5.1`, gate, lalu review independen (`rust-reviewer`) sebelum merge pertama ke `rust-rewrite`. |
| `s2-urlfilter` `584eb1f8` | Oracle Go, engine Rust, perbaikan regex/Unicode/hosts/`badfilter`, `matches` 3/3 lulus, `differential_urlfilter` (`AGH_FUZZ_SECS=2`) **5.747 tetap + 13.056 acak (`0` beda)**. | Audit tes Go `urlfilter@v0.23.4` (`rules/match_test.go`, `dnsengine_test.go`), jalankan fuzz 600s (`AGH_FUZZ_SECS=600`), ukur waktu dan memori per aturan secara solo (`bench.go` vs `examples/measure.rs`), gate, lalu review independen. |
| `s3-dnsproxy` `314f56a1` | Oracle Go (`plain_proxy_go` sempat lolos 92 skrip/0 beda sebelum edit terakhir), UDP/TCP, cache, ECS, routing, rate limit, fastest-address. **Berhenti di tengah edit (`E0560`)**. | **Wajib perbaiki kompilasi dulu:** `src/server.rs:167,321` & `tests/behaviour.rs:67` mengisi `Request::custom_upstream: None`, tetapi `pub struct Request` di `src/lib.rs` belum menambahkan field tersebut; cek juga `agh_base::netutil::{SubnetSet, extract_reversed_addr}` untuk `Routes::validate_private` di `src/route.rs`. Lanjut verifikasi EDNS, DNS64, pending, 3 mode upstream (termasuk multi-kandidat `fastest_addr` port tinggi), fallback, source IP UDP, ID acak OS, fuzz 600s, gate, benchmark solo, review. |
| `s5-dnscrypt` `6a109702` | Oracle Go `b0a69d04`, parser stamp Rust dan tes test-first. | `certificate`, `client`, dan `server` masih belum ada. Kerjakan di Slot A segera setelah `s-bbolt` berpindah ke reviewer/merge. Uji Go klien ↔ Rust server dan Rust klien ↔ Go server (UDP & TCP, kedua construction). |
| `harness` `143119c0` | `dnsdiff` punya skenario `fastest-addr` dan `aged-data`. | Audit `go test ./rust/oracle/dnsdiff` & verifikasi cakupan multi-kandidat TCP probe `fastest_addr` dengan stub lokal port tinggi. |
| `prep-config` `63d3d6d6` | Diperluas dari `5512bfed`: ditambah `bootstrap`, `sessions` (`sessions.db` + faketime), `tls_reload` (`FSWatcher`), dan `TestDirectMigrationsTo35` (`v1..v34 -> 35`). `go test ./rust/oracle/config ./internal/configmigrate` & `go vet` **lolos**. | Siap digabung setelah gelombang 1. |
| `prep-runtime` `a8d63bbf` | Oracle Go `rust/oracle/runtime` + `rust/spec/runtime.md` untuk `filtering`, `client`, `querylog`, `stats`, `dnsforward`. `go test ./rust/oracle/runtime` (4 suite) & `go vet` **lolos**. | Siap digabung setelah gelombang 1. |
| `prep-dhcp` `7a62e14a` | Oracle lease/index dan pembacaan `leases.json` dengan Go lama dan baru + rencana veth di `rust/spec/dhcp.md`. | Koordinator masih perlu melengkapi oracle paket `v4_frame`, `v6_frame` (lewat custom `dhcpsvc.NetworkDeviceManager`), rute HTTP `dhcpd.Create`, serta smoke test interface `veth0`/`veth1` lewat `rootlesskit unshare -nm`. |

Fuzz `agh-base` 600 detik terbukti dengan 21 kasus tetap, 29.987.400 acak, seed `2026122601`, 0 perbedaan. Fuzz `agh-os` (terhenti) dan `agh-sys` (belum jalan) 600 detik masih perlu dijalankan setelah merge gelombang 1 stabil. `features.done` masih **0/447**.

### Status lingkungan yang sudah terverifikasi ulang (2026-12-27 WIB)

`cargo test --workspace` di `rust-rewrite` (`b12e2b28`/`ad66b47d`) **LOLOS 173 passed (23 suites, 46.52s)** termasuk `agh-sys --test service` (`0 fixed and 140 random cases, seed 1, 0 differences`). `rootlesskit unshare -nm true` exit `0`, dan pembuatan pair `veth0`/`veth1` dalam `rootlesskit unshare -nm` berhasil (`net:[4026532808]`). Blocker lama `NoNewPrivs=1` tidak terjadi di host saat ini; Docker socket lokal tetap tidak tersedia. Jangan pakai `AGH_SKIP_NAMESPACE_TESTS` sebagai bukti lulus.

## 3. Lima subagen dan tugas pertama

Koordinator mengatur antrean dan beban, memegang branch utama, menggabungkan `Cargo.lock` dan `rust/KNOWN_BUGS.md`, menjalankan gate gabungan, dan memperbarui `MAP.md`, `HANDOFF.md`, `FEATURES.md`, dan `REPORT.md`. Alokasikan lima slot sebagai berikut.

| Slot | Tugas pertama | Sesudahnya |
|---|---|---|
| A | `s-bbolt` (`cd2cfe78`): tuntaskan fuzz 600s `decode_same_as_go`, `real_stats_db`, audit tes Go, dan gate. | Serahkan ke reviewer independen (slot bebas), tutup temuan review jika ada, lalu bantu gelombang berikutnya (`agh-config` / fuzz tertunda). |
| B | `s2-urlfilter` (`584eb1f8`): audit unit test `urlfilter@v0.23.4`, ADR-006/013, fuzz 600s, dan gate. | Tunggu benchmark solo dari koordinator, lalu serahkan ke reviewer independen. |
| C | `s3-dnsproxy` (`314f56a1`): perbaiki `E0560` (`Request::custom_upstream` di `src/lib.rs`) + `Routes::validate_private`, verifikasi oracle/behaviour penuh, fuzz 600s, dan gate. | Tunggu benchmark solo dari koordinator, lalu serahkan ke reviewer independen. |
| D | `s5-dnscrypt` (`6a109702`): langsung kerjakan `certificate`, `client`, `server`, uji interoperabilitas Go↔Rust UDP/TCP & kedua construction, fuzz 600s, dan gate. | Serahkan ke reviewer independen, lalu masuk antrean Gelombang 2. |
| E | `prep-dhcp` (`7a62e14a`) & `harness` (`143119c0`): lengkapi oracle `v4_frame`/`v6_frame`, rute HTTP DHCP, smoke test `veth`, dan audit `dnsdiff` multi-kandidat `fastest-addr` (nol beban build Rust). | Setelah persiapan beres, langsung berfungsi sebagai **reviewer independen** (`rust-reviewer`) bergantian untuk crate yang selesai (selalu berbeda dari penulis crate-nya). |

Koordinator ikut menangani merge berurutan, rekonsiliasi `Cargo.lock`/`KNOWN_BUGS.md`, benchmark solo, serta mengarahkan Gelombang 2–5 ke 5 slot secara seimbang (maksimal 3–4 penulis Rust aktif + 1–2 slot untuk oracle Go/harness/reviewer read-only).

**Brief wajib untuk tiap agen**

- Satu worktree dan branch milik sendiri. Edit hanya crate dan folder oracle yang ditugaskan. Laporkan kebutuhan lintas crate kepada koordinator. Review baca saja, dengan sumber Go, commit Rust yang diperiksa, dan bukti tes.
- Siklus bagian 8 `../PROMPT.md`: klaim, baca Go dan tesnya, buat oracle, port tes dan lihat gagal dulu, port implementasi, buktikan 0 beda, fuzz minimal 600 detik, jalankan gate, ukur jalur query, review independen, dan commit. Pakai versi dependency yang disetujui dan cek dokumentasi crate saat mulai memakainya.
- Dari `rust/` jalankan `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, dan `cargo check --workspace --target aarch64-unknown-linux-gnu`. Untuk fuzz set `AGH_FUZZ_SECS=600` dan catat seed, durasi, kasus dan keluaran. Tiap agen menjalankan satu tugas berat sekaligus. Di total 5 slot aktif, batasi maksimal 3–4 proses build/fuzz Rust bersamaan dengan `CARGO_BUILD_JOBS=2` (turunkan ke `CARGO_BUILD_JOBS=1` atau jeda satu slot build jika swap/timeout naik); slot ke-4/5 dipakai Go oracle, harness, atau reviewer baca saja. Jadwalkan benchmark **sendirian** saat tidak ada build/fuzz lain.
- Tes jaringan di localhost, port tinggi, upstream stub lokal. Untuk tes namespace gunakan `rootlesskit unshare -nm`. Gunakan direktori sementara sendiri dan bersihkan setelah tes. Jangan ubah mesin, DNS, layanan, atau data asli. Jangan jalankan Go dengan `--update`, `POST /control/update`, `autofix`, atau `set_static_ip`.
- Commit lokal per modul. Pakai `wip:` jika bukti belum lengkap. Tanpa atribusi dan tanpa push. Perbarui handoff crate. Lapor maksimal 10 baris berisi `PASS`, `ISSUES`, atau `BLOCKED`, commit, perintah, hasil, dan tes yang belum jalan.

## 4. Urutan integrasi sampai akhir

1. **Gelombang 1** · Jalankan bbolt, urlfilter, dnsproxy dasar, DNSCrypt, dan persiapan/review sekaligus di 5 slot (Slot A–E). Urutan merge setelah review bersih adalah bbolt → urlfilter → dnsproxy → DNSCrypt → persiapan/harness. Cek `cargo test --workspace` sesudah setiap merge. Konflik bbolt yang sudah diketahui ada di `rust/Cargo.lock` dan `rust/KNOWN_BUGS.md`. Lockfile worktree WIP menyimpan dependency yang dipakai masing-masing. Integrasikan lock dari manifest yang benar dan ulang tes. Untuk bbolt, pertahankan 13 entri `agh-dnsmsg`/`agh-sys` yang sudah ada di `rust/KNOWN_BUGS.md` dan tambahkan catatan gob `[]countPair`.
2. **M1 khusus benchmark** · Bangun `agh-slice` dari filter, proxy, dan cache. Jalankan `python3 rust/bench/bench.py go=bin/agh-go goslice=bin/goslice rust=<bin> --lists both --rounds 5` dengan inti CPU dipisah (`taskset`) saat **nol** build/fuzz berjalan. ADR-019 mensyaratkan lebih baik dari kedua binary Go pada CPU/query, p50, p99, QPS, dan RSS. Jika gagal, profil dan perbaiki desain sebelum maju ke port yang bergantung pada M1.
3. **Gelombang 2** · Setelah M1 dan bbolt, paralelkan `agh-config` (migrasi 0→35), `agh-net`/`agh-user`, dan setelah prasyarat config tergabung paralelkan DoT/DoQ, DoH HTTP/1.1+2+3, integrasi DNSCrypt, DHCPv4/v6, dan `agh-filtering` di hingga 4 slot penulis + 1 slot reviewer/oracle. Siapkan kasus route scope 12 di slot bebas.
4. **Gelombang 3** · Port `agh-client`, `agh-querylog`, dan `agh-stats` paralel di slot terpisah. Berikutnya port `agh-dnsforward` dengan urutan sembilan tahap di `internal/dnsforward/requesthandler.go:33`: initial, DDR, DHCP hosts, DHCP addrs, filter request, upstream, filter response, ipset, query log/statistik. Ulang benchmark solo dan periksa CPU/query di bawah Go.
5. **Gelombang 4** · Koordinator membuat kerangka `agh-home/lib.rs` dan mux HTTP. Bagi pekerjaan tanpa file tumpang tindih ke hingga 4 slot penulis + 1 slot reviewer/harness: (1) auth, sesi, install, profil, mobileconfig; (2) route DNS, filtering, klien, access, rewrite, blocked services; (3) querylog, stats, DHCP, TLS, status, update; (4) main, CLI, log, sinyal, embed aset `client_v2/build/static`. Jalankan replay, `installdiff.py`, `authdiff.py`, dan `netnsdiff.py`.
6. **Gelombang 5** · Rotasi 5 slot untuk dnsdiff ≥1 juta, fuzz 1 jam/parser, soak 2 jam, Playwright, migrasi/data tulisan silang, DHCP veth namespace, dan gate platform (`deny`, `audit`, `aarch64`). Benchmark final berjalan **sendirian**. Reviewer independen periksa hasil akhir dan koordinator isi `rust/REPORT.md`.

## 5. Perintah untuk mulai lagi

```bash
export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2
cd /home/atomic/Documents/Tools/adguardrust/adguardhome-rs
git status --short --branch
git worktree list
git log --oneline -5
(cd rust && cargo test --workspace)
python3 rust/tools/features.py

# Worktree s-bbolt/rust: scripts_same_as_go 600s sudah lolos (cd2cfe78); jalankan sisa decode_same_as_go + stats fixture.
AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-bbolt --test gob decode_same_as_go -- --exact --nocapture
AGH_STATS_DB="$(cd .. && pwd)/bin/ageddata-tmp/stats.db" # atau uji fixture AGH_STATS_DB sesuai tests/gob.rs

# Worktree s2-urlfilter/rust dan s3-dnsproxy/rust masing-masing.
cargo test -p agh-urlfilter --test oracle -- --nocapture
cargo test -p agh-dnsproxy --test oracle -- --nocapture   # perbaiki dulu E0560 Request::custom_upstream di lib.rs
cargo test -p agh-dnsproxy --test behaviour

# Di akar worktree s5-dnscrypt, lalu dari rust/.
go test ./rust/oracle/dnscrypt
(cd rust && cargo test -p agh-dnscrypt --test oracle -- --nocapture)
```

Perintah build pembanding dan tes rilis ada di `rust/HANDOFF.md` dan `../PROMPT.md`. Utang harness masih mencakup `safebrowsing`/parental dengan stub lokal dan `ipset` di namespace. Catat temuan Go yang tampak oleh pemanggil di `rust/KNOWN_BUGS.md`.

## 6. Syarat penerimaan

- Semua 447 baris `FEATURES.md` punya kasus lolos dan semua tes Go dalam scope punya padanan Rust atau pengecualian dengan alasan spesifik.
- `dnsdiff` mencatat 0 perbedaan pada ≥1 juta query dan semua kasus tetap untuk UDP, TCP, DoT, DoH, DoQ, dan DNSCrypt.
- `rust-anything app replay` 100%, `gate` lulus dengan konfigurasi penuh, `installdiff` dan `authdiff` 0 perbedaan.
- Migrasi semua skema sampai 35 sama dengan Go. Config dan data tulisan Go/Rust dapat dibaca silang. Playwright `client_v2/tests/e2e` lulus dengan backend Rust.
- DHCPv4/v6 teruji di namespace. Fuzz diferensial 1 jam per parser mencatat 0 crash dan 0 beda. Soak 2 jam dengan reload filter/config mencatat 0 panic, 0 jawaban salah, dan RSS stabil.
- Fmt, clippy, tes workspace, `cargo deny`, `cargo audit`, dan `aarch64-unknown-linux-gnu` bersih. Binary berjalan mandiri tanpa Go, Node, atau file dari repo pembanding.
- Benchmark bergantian minimal lima putaran median dengan `taskset`. p50/p99 tidak lebih lambat di semua skenario. QPS hit/blokir minimal setara Go. RSS idle di bawah Go dan RSS setelah 100.000 domain diblokir ≤150 MB. Target p99 hit/blokir ≤50% Go, QPS hit/blokir ≥1,5×, RSS idle ≤20 MB, RSS sesudah blokir ≤60 MB. Lampirkan hasil nyata setiap skenario termasuk daftar nyata, satu klien, DoT dan DoH.

Tutup pekerjaan hanya jika semua syarat terbukti, seluruh sisa scope terblokir atau butuh izin, atau pengguna meminta stop. Bagian 11 `../PROMPT.md` mengatur izin `sudo`, push/publikasi, port rendah, pemasangan layanan, perubahan mesin, pelonggaran gate dan perubahan perilaku. Cipher CBC ADR-018 serta perubahan cara meneruskan argumen skrip layanan masih menunggu keputusan pengguna. Tanyakan bersama saat pekerjaan independen habis. Jika pengguna meminta stop, hentikan agen dan job milik tugas, commit WIP di setiap worktree kotor, dan perbarui handoff.
