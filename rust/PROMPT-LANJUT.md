# Lanjutkan rewrite AdGuard Home dari Go ke Rust sampai terverifikasi

Mulai sekarang. Kerjakan hingga seluruh syarat penerimaan di bawah ini terbukti di `rust/REPORT.md`. Lanjutkan dari commit yang sudah tersimpan. Pertahankan crate dan tes yang sudah ada. **Gunakan maksimal tiga subagen aktif sekaligus**, di luar koordinator. Instruksi ini menggantikan penjadwalan 10 subagen dari prompt sebelumnya.

## 1. Repo dan aturan yang harus dibaca

- Repo kerja `/home/atomic/Documents/Tools/adguardrust/adguardhome-rs`, branch utama `rust-rewrite`. Semua path di bawah dihitung dari sini. Gunakan checkout dan worktree yang sudah ada. Buat worktree tambahan di `.worktrees/` dalam repo yang sama hanya untuk scope baru.
- Sumber pembanding Go asli `/home/atomic/Documents/Tools/adguardrust/Adguardhome`, commit `36a05268`. Perlakukan sebagai baca saja. Di repo kerja, pertahankan kode Go asli, `client_v2/`, dan rekaman `rust/app-cases`. Kode Go tambahan masuk ke `rust/oracle/`.
- Baca `rust/HANDOFF.md`, `rust/MAP.md`, `../PROMPT.md` bagian 3, 5, 6, 8–13, `rust/DECISIONS.md`, `rust/GLOSSARY.md`, `rust/AGENTS.md`, `rust/REVIEW-PLAN.md`, dan `rust/REPORT.md`. Baca `HANDOFF.md` crate di **worktree cabangnya** sebelum mengerjakannya. Repo dan bukti tes terbaru mengalahkan catatan lama. Pakai CodeGraph lebih dulu jika repo terindeks, dan RTK sesuai `/home/atomic/.codex/RTK.md`.
- Fase 0 sudah dikerjakan. Mulai dengan `git status --short --branch`, `git worktree list`, dan `git log --oneline -5` pada branch terkait. Dari `rust/`, ekspor `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2` lalu jalankan `cargo test --workspace`. Laporkan ringkas dan langsung kerjakan scope yang bisa maju.

## 2. Posisi tersimpan, 2026-12-27 WIB

Kode terakhir yang tergabung di branch utama sebelum commit serah terima adalah `b12e2b28`. Scope 0, 1, 1b, dan 11 sudah tergabung. Periksa worktree berikut sebelum mengubah apa pun.

| Branch dan commit | Isi | Langkah lanjut dan batas bukti |
|---|---|---|
| `s-bbolt` `dad33293` | Perbaikan awal `aa89592f`, guard ID transaksi di `2734430f`, catatan verifikasi. | Review independen B+tree, pengurutan fsync, validasi halaman dan transaksi, serta gob. Ulang fuzz 600 detik di dua tes diferensial pada kode akhir. Fuzz DB saat stop berakhir 143. Fmt, clippy, aarch64 dan fixture statistik 5 unit pada empat ukuran halaman dilaporkan lulus penulis untuk `2734430f`. Ulang gate di branch gabungan. |
| `s2-urlfilter` `a2b973c7` | Oracle Go, engine Rust, ADR-006/013, tes paritas dan alat ukur. Snapshot menangkap perubahan regex dan Unicode saat penulis masih bekerja. | Penulis melaporkan 1.555 kasus tetap cocok. Run acak pendek masih menemukan beda sintaks regex. Jalankan oracle lagi, port tes Go yang kurang, simpan temuan sebagai kasus regresi, fuzz 600 detik, ukur waktu dan memori per aturan, review. |
| `s3-dnsproxy` `b09cdea6` | Oracle Go, UDP/TCP, cache, ECS, routing, rate limit dan fastest-address, trait upstream. | Tes antara yang dilaporkan penulis mencakup 173 skrip dan sekitar 4.000 query dengan 0 beda. Ulang pada snapshot ini. Periksa EDNS, DNS64, pending, tiga mode upstream, fallback, source IP UDP, dan ID acak dari OS. |
| `s5-dnscrypt` `6a109702` | Oracle Go `b0a69d04`, parser stamp Rust dan tes test-first. | `certificate`, `client`, dan `server` masih belum ada. Jalankan oracle Go, lanjutkan dari tes yang sudah ada. Uji Go klien ↔ Rust server dan Rust klien ↔ Go server melalui UDP dan TCP, serta kedua construction. Pakai library kriptografi yang tersedia di manifest untuk interoperabilitas. |
| `harness` `143119c0` | `dnsdiff` punya skenario `fastest-addr` dan `aged-data`. | Go lawan Go 0 beda tetap dan 0 paket hilang. `aged-data` punya satu selisih TTL sementara yang hilang saat diulang. Skenario fastest memeriksa satu kandidat dari dua upstream. Uji beberapa kandidat yang memakai probe TCP secara terpisah dengan stub lokal dan port tinggi. |
| `prep-config` `5512bfed` | Oracle `rust/oracle/config` dan `rust/spec/config.md`. Go lulus 35 transisi skema, round trip versi sama, kasus error, dan operasi dasar net/TLS/login/validasi. | Masih perlu oracle tambahan untuk bootstrap, perubahan berkas sertifikat, sesi, dan migrasi lengkap ke versi 35 dari semua versi lama. Scope Rust menunggu M1 dan bbolt. |
| `prep-dhcp` `7a62e14a` | Oracle lease/index dan pembacaan `leases.json` dengan Go lama dan baru. Tes Go lulus, rencana veth di `rust/spec/dhcp.md`. | Oracle paket v4/v6, rute HTTP, dan veth masih terbuka. |
| `prep-runtime` `b12e2b28` | Worktree sudah dibuat, masih kosong dari perubahan scope ini. | Isi oracle filter, client, querylog, stats, dan dnsforward beserta `rust/spec/runtime.md`. |

Fuzz `agh-base` 600 detik terbukti dengan 21 kasus tetap, 29.987.400 acak, seed `2026122601`, 0 perbedaan. Run `agh-os` dihentikan sebelum selesai, dan oracle `agh-sys` dalam antrean tersebut belum berjalan. Fuzz 600 detik untuk keduanya masih perlu. `features.done` masih **0/447**. Baris harus menunjuk kasus yang sudah lulus untuk perilaku yang dijanjikan. Jangan tandai protokol, API, atau penyimpanan tingkat aplikasi hanya dari bukti komponen parsial.

### Blocker lingkungan yang sudah diperiksa

`cargo test --workspace` di `b12e2b28` gagal dengan exit 101 pada `agh-sys::services_same_as_go`. `rootlesskit unshare -nm true` gagal karena `newuidmap` tidak bisa menulis `uid_map` (`Operation not permitted`, lingkungan `NoNewPrivs=1`). Sumber sub-ID statis dan dinamis sama-sama gagal. `unshare -Urnm` berhasil membuat namespace jaringan dan mount dalam diagnostik saja. Socket Docker tidak tersedia. Catat jika blocker berulang, teruskan scope independen, dan pertahankan tes serta gate final utuh. Jalankan ulang pada lingkungan yang mendukung metode namespace yang disetujui. Jangan pakai `AGH_SKIP_NAMESPACE_TESTS` sebagai bukti lulus.

## 3. Tiga subagen dan tugas pertama

Koordinator mengatur antrean dan beban, memegang branch utama, menggabungkan `Cargo.lock` dan `rust/KNOWN_BUGS.md`, menjalankan gate gabungan, dan memperbarui `MAP.md`, `HANDOFF.md`, `FEATURES.md`, dan `REPORT.md`. Alokasikan tiga slot sebagai berikut.

| Slot | Tugas pertama | Sesudahnya |
|---|---|---|
| A | `s-bbolt`: tuntaskan bukti fuzz dan review independen dari penulis lama. | Tutup temuan review, lalu ambil `s5-dnscrypt` begitu slot kosong. Jadwalkan reviewer bbolt atau DNSCrypt yang berbeda dari penulis perubahan terakhir. |
| B | `s2-urlfilter`: lanjut dari oracle dan implementasi yang ada. | Verifikasi ADR-006/013, ukur memori per aturan, dan serahkan review ke agen lain. |
| C | `s3-dnsproxy`: lanjut dari snapshot, jalankan tes awal dan selesaikan proxy dasar. | Serahkan review ke agen lain. Setelah proxy dasar masuk branch utama, slot ini dapat mengambil protokol terenkripsi atau membantu oracle. |

Pakai slot yang bebas untuk `prep-runtime`, menyelesaikan utang `prep-config` dan `prep-dhcp`, harness, serta review baca saja. Ganti peran saat modul berganti. Jika semua slot terisi, reviewer antre sampai slot tersedia. Koordinator dapat langsung mengerjakan persiapan yang independen.

**Brief wajib untuk tiap agen**

- Satu worktree dan branch milik sendiri. Edit hanya crate dan folder oracle yang ditugaskan. Laporkan kebutuhan lintas crate kepada koordinator. Review baca saja, dengan sumber Go, commit Rust yang diperiksa, dan bukti tes.
- Siklus bagian 8 `../PROMPT.md`: klaim, baca Go dan tesnya, buat oracle, port tes dan lihat gagal dulu, port implementasi, buktikan 0 beda, fuzz minimal 600 detik, jalankan gate, ukur jalur query, review independen, dan commit. Pakai versi dependency yang disetujui dan cek dokumentasi crate saat mulai memakainya.
- Dari `rust/` jalankan `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, dan `cargo check --workspace --target aarch64-unknown-linux-gnu`. Untuk fuzz set `AGH_FUZZ_SECS=600` dan catat seed, durasi, kasus dan keluaran. Tiap agen menjalankan satu tugas berat sekaligus. Maksimal tiga agen build Rust bersamaan dengan `CARGO_BUILD_JOBS=2`. Jika swap atau timeout naik, kurangi paralelisme. Jadwalkan benchmark saat tidak ada build/fuzz lain.
- Tes jaringan di localhost, port tinggi, upstream stub lokal. Untuk tes namespace gunakan `rootlesskit unshare -nm`. Gunakan direktori sementara sendiri dan bersihkan setelah tes. Jangan ubah mesin, DNS, layanan, atau data asli. Jangan jalankan Go dengan `--update`, `POST /control/update`, `autofix`, atau `set_static_ip`.
- Commit lokal per modul. Pakai `wip:` jika bukti belum lengkap. Tanpa atribusi dan tanpa push. Perbarui handoff crate. Lapor maksimal 10 baris berisi `PASS`, `ISSUES`, atau `BLOCKED`, commit, perintah, hasil, dan tes yang belum jalan.

## 4. Urutan integrasi sampai akhir

1. **Gelombang 1** · Kerjakan bbolt, urlfilter, dnsproxy dasar, DNSCrypt, dan persiapan sesuai antrean tiga slot. Urutan merge setelah review bersih adalah bbolt → urlfilter → dnsproxy → DNSCrypt → persiapan/harness. Cek `cargo test --workspace` sesudah setiap merge. Konflik bbolt yang sudah diketahui ada di `rust/Cargo.lock` dan `rust/KNOWN_BUGS.md`. Lockfile worktree WIP menyimpan dependency yang dipakai masing-masing. Integrasikan lock dari manifest yang benar dan ulang tes. Untuk bbolt, pertahankan anotasi gob `[]countPair` bersama catatan scope lama.
2. **M1 khusus benchmark** · Bangun `agh-slice` dari filter, proxy, dan cache. Jalankan `python3 rust/bench/bench.py go=bin/agh-go goslice=bin/goslice rust=<bin> --lists both` dengan inti CPU dipisah. ADR-019 mensyaratkan lebih baik dari kedua binary Go pada CPU/query, p50, p99, QPS, dan RSS. Jika gagal, profil dan perbaiki desain sebelum maju ke port yang bergantung pada M1.
3. **Gelombang 2** · Setelah M1 dan bbolt, jalankan `agh-config` (migrasi 0→35) dan `agh-net`/`agh-user` pada slot terpisah. Setelah prasyarat config tergabung, lanjutkan DoT, DoH HTTP/1.1, HTTP/2, HTTP/3, DoQ, integrasi DNSCrypt, DHCPv4/v6, dan `agh-filtering`. Siapkan kasus route scope 12 di slot yang bebas.
4. **Gelombang 3** · Port `agh-client` setelah DHCP dan filtering. Pisahkan `agh-querylog` dan `agh-stats` ke dua tugas. Berikutnya port `agh-dnsforward` dengan urutan sembilan tahap di `internal/dnsforward/requesthandler.go:33`: initial, DDR, DHCP hosts, DHCP addrs, filter request, upstream, filter response, ipset, query log/statistik. Ulang benchmark dan periksa CPU/query di bawah Go.
5. **Gelombang 4** · Koordinator membuat kerangka `agh-home/lib.rs`. Bagi pekerjaan tanpa file tumpang tindih. Satu agen auth, sesi, install, profil, dan mobileconfig. Satu agen route DNS, filtering, klien, access, rewrite, dan blocked services. Satu agen querylog, stats, DHCP, TLS, status, dan update. Setelah modul stabil, alokasikan satu slot untuk main, CLI, log, sinyal, dan aset build `client_v2/build/static` tertanam. Jalankan replay, `installdiff.py`, `authdiff.py`, dan `netnsdiff.py`.
6. **Gelombang 5** · Rotasi tiga slot untuk dnsdiff ≥1 juta, fuzz 1 jam/parser, soak 2 jam, Playwright, migrasi/data tulisan silang, DHCP veth, dan gate platform. Benchmark final berjalan sendirian. Reviewer independen periksa hasil akhir dan koordinator isi `rust/REPORT.md`.

## 5. Perintah untuk mulai lagi

```bash
export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2
cd /home/atomic/Documents/Tools/adguardrust/adguardhome-rs
git status --short --branch
git worktree list
git log --oneline -5
(cd rust && cargo test --workspace)
python3 rust/tools/features.py

# Worktree s-bbolt/rust, jalankan secara berurutan.
AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-bbolt --test db scripts_same_as_go -- --exact --nocapture
AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-bbolt --test gob decode_same_as_go -- --exact --nocapture

# Worktree s2-urlfilter/rust dan s3-dnsproxy/rust masing-masing.
cargo test -p agh-urlfilter --test oracle -- --nocapture
cargo test -p agh-dnsproxy --test oracle -- --nocapture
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
