# Prompt lanjutan: rewrite core AdGuard Home dari Go ke Rust

Lanjutkan pekerjaan dari repo yang sudah ada sampai semua syarat penerimaan di `rust/REPORT.md` terbukti 100%. Terus bekerja lintas scope; satu scope, satu gelombang, atau satu laporan subagent bukan akhir tugas. Jangan menunggu balasan pengguna di antara pekerjaan yang bisa dilanjutkan.

**Jangan ulangi Fase 0, jangan membuat repo/folder kerja baru, dan jangan menulis ulang crate yang sudah ada.** Pertahankan tes dan implementasi yang sudah terbukti. Repo aktual dan output perintah terbaru selalu mengalahkan snapshot di dokumen ini. Pengguna terakhir meminta batas **maksimal 3 subagent aktif** selain koordinator. Jangan memakai batas 5 yang pernah tertulis pada prompt lama.

## 1. Repo, batas kerja, dan dokumen wajib

- Repo: `/home/atomic/Documents/Tools/adguardrust/adguardhome-rs`, branch utama `rust-rewrite`. Pakai worktree yang sudah tersedia; worktree baru hanya boleh dibuat di `.worktrees/` dalam repo ini untuk scope baru.
- Sumber Go asli: `/home/atomic/Documents/Tools/adguardrust/Adguardhome`, baca saja. Jangan mengubah Go sumber, `client_v2/`, atau rekaman `rust/app-cases/`. Oracle Go tambahan masuk ke `rust/oracle/`.
- Ikuti `/home/atomic/.codex/RTK.md`: awali setiap perintah shell dengan `rtk`. Jika repo punya `.codegraph/`, gunakan CodeGraph sebelum grep atau membaca kode untuk pertanyaan simbol/call path.
- Sebelum edit, baca berurutan: `rust/HANDOFF.md`, `rust/MAP.md`, `rust/REPORT.md`, dokumen ini, `../PROMPT.md` bagian 3, 5, 6, 8–13, `rust/DECISIONS.md`, `rust/GLOSSARY.md`, `rust/AGENTS.md`, `rust/REVIEW-PLAN.md`, dan `rust/KNOWN_BUGS.md`. Baca `HANDOFF.md` crate pada worktree yang akan disentuh.
- Bagian 8 dari `../PROMPT.md` menetapkan siklus 10 langkah. Bagian 9 menetapkan syarat akhir; bagian 11 batas izin; bagian 12 aturan macet. Ikuti semuanya.
- Set environment Rust: `export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2`. RAM host 12 GB. Pantau swap dan kurangi pekerjaan build bersamaan jika tekanan memori atau timeout meningkat.

## 2. Langkah pertama saat melanjutkan

Jangan mulai ulang Fase 0. Verifikasi keadaan terbaru di repo utama dan setiap worktree yang akan disentuh:

```bash
cd /home/atomic/Documents/Tools/adguardrust/adguardhome-rs
git status --short --branch
git worktree list
git log --oneline -5
export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2
(cd rust && cargo test --workspace)
python3 rust/tools/features.py
```

Periksa proses/agen tugas sebelumnya sudah berhenti. Jangan menghapus atau menimpa perubahan worktree. Jalankan baseline workspace sekali sebelum memulai build subagent, lalu laporkan maksimal 5 baris: branch/commit, worktree kotor atau bersih, hasil tes baseline, hitungan fitur, dan blocker. Setelah itu langsung lanjut.

## 3. Snapshot terakhir yang diketahui

Snapshot ini diverifikasi pada repo saat prompt dibuat. Periksa ulang sebelum bertindak.

- Branch utama `rust-rewrite`: `d053842d`, bersih. Scope 0 (harness), 1 (`agh-base`, `agh-json`, `agh-os`), 1b (`agh-dnsmsg`), dan 11 (`agh-sys`) sudah tergabung.
- Worktree aktif yang relevan dan commit terakhirnya:

| Worktree | Branch / commit | Status dan langkah berikut |
|---|---|---|
| `.worktrees/s-bbolt` | `s-bbolt` / `c837be3` (after `290a7cd1`) | P2 fixed: `real_stats_db` keeps direct open of original fixture plus four repage sizes; targeted test PASS (5 original units + 5 each page size). Gob fuzz/gates on base commit PASS per worktree; reviewer recheck of fix and merge pending. |
| `.worktrees/s2-urlfilter` | `s2-urlfilter` / `36f6c944` + map `1e65f144` + exact cases `141ef665` | Five exact DNS partial cases added after last 600s fuzz; Go tests/vet pass. Final corpus fuzz 600s queued after DNSCrypt/DNSProxy idle; prior crate gates PASS except workspace uid_map. Review found no source mismatch; web/API exceptions and per-rule memory still need closure. |
| `.worktrees/s3-dnsproxy` | `s3-dnsproxy` / `856af40f` | Fuzz/gates lulus kecuali workspace uid_map. Review P2 meminta fixed tests DNS64 SOA TTL/CNAME/excluded AAAA/PTR stripping dan fuzz ulang 600s; W2 sedang menutup temuan. |
| `.worktrees/s5-dnscrypt` | `s5-dnscrypt` / `6a109702` + WIP | Certificate/framing/packet/client/server first pass; TXT escape regression fixed. Go↔Rust client/server interop passes 4 UDP/TCP combinations; short parser run 93.404/0. Go audit, 600s fuzz, gates/review pending. |
| `.worktrees/prep-config` | `prep-config` / `caa086ca` | Go `test -count=1` passed 7 packages + vet 0 diagnostics; HANDOFF maps tests/oracle/spec and lists uncovered config helper cases. No Rust parity. |
| `.worktrees/prep-runtime` | `prep-runtime` / `4b92f01c` | Go `test -count=1` passed 11 packages + vet 0 diagnostics; HANDOFF maps oracle operations and lists unrepresented cases/fuzz/bench/platform tests. No Rust parity. |
| `.worktrees/prep-dhcp` | `prep-dhcp` / `9e36a917` | Oracle Go frame v4/v6, routes, config/legacy validation dan `GO-TEST-MAP.md` lengkap; `go test` 660 passed/3 packages + vet lulus. Rust parity dan veth namespace masih scope implementasi/bukti berikutnya. |
| `.worktrees/harness` | `harness` / `143119c0` | `go test ./rust/oracle/dnsdiff` compile-only, tanpa test cases. Upstream Go `internal/fastip` 4 tests lulus dengan ping port tinggi dinamis; aplikasi meng-hardcode TCP probe 80/443, jadi probe integrasi positif multi-kandidat BLOCKED oleh aturan larangan port <1024. Jangan mencoba bind/akses port tersebut. |

Worktree lama `s-dnsmsg`, `s-sys`, `s1-base`, `s1-json`, dan `s1-os` juga ada. Jangan mengubah atau menghapusnya. Untuk status detail serta output historis, baca HANDOFF dan REPORT; jangan menganggap output lama sebagai bukti baru.

- `rust/features.done` diketahui kosong: 0/447. Isi hanya setelah tes fitur lulus dan ada bukti yang dapat diulang.
- Fuzz 600s `agh-base`: 21 tetap, 29.987.400 acak, seed 2026122601, 0 beda. Ulang fuzz `agh-os` dan `agh-sys` sesudah merge sesuai jadwal.
- Snapshot tes workspace lama: 173 passed, 0 failed. Ini bukan pengganti tes baru saat resume.
- `rootlesskit unshare -nm` gagal pada resume (newuidmap/uid_map `Operation not permitted`, NoNewPrivs=1). Jangan pakai `AGH_SKIP_NAMESPACE_TESTS`. Native `unshare -Urnm` dapat membuat veth di namespace ephemeral tetapi DHCP/protocol tests belum jalan; gunakan native namespace jika pengujian aplikasi bisa berjalan di situ, dokumentasikan command/mekanisme. Socket Docker pernah tidak tersedia.

## 4. Tiga subagent: pembagian dan batas

Gunakan maksimal **3 subagent aktif sekaligus** di luar koordinator. Buat worktree dan branch yang sudah ada menjadi batas isolasi. Jangan izinkan dua penulis mengubah file/crate yang sama. Pada awalnya, jalankan tiga pekerjaan Gelombang 1 ini:

| Agen | Worktree awal | Tugas |
|---|---|---|
| A | `.worktrees/s-bbolt` | Selesaikan bukti bbolt di bawah ini; commit lokal. |
| B | `.worktrees/s2-urlfilter` | Selesaikan urlfilter di bawah ini; commit lokal. |
| C | `.worktrees/s3-dnsproxy` | Selesaikan dnsproxy dasar di bawah ini; commit lokal. |

Koordinator tetap memegang branch `rust-rewrite`, audit keadaan, menangani merge berurutan, konflik `Cargo.lock`/`KNOWN_BUGS.md`, benchmark solo, dan bukti akhir. Jangan membangun di koordinator ketika tiga subagent sedang menjalankan build/fuzz berat. Maksimal 3 pekerjaan build/fuzz Rust berat bersamaan; satu tugas berat per agen. Benchmark selalu berjalan **sendirian**, tanpa compile, test berat, atau fuzz di slot mana pun.

Setelah penulis membekukan commit dan melapor, rotasikan tiga slot, jangan menambah slot keempat:

- Reviewer harus subagent berbeda dari penulis crate, read-only, dan memeriksa Go, Rust, tes, batas error, serta hasil fuzz. Agen A/B/C dapat saling meninjau crate yang bukan mereka tulis.
- Review gelombang 1 yang wajib: bbolt, urlfilter, dnsproxy, DNSCrypt. Jadwalkan segera setelah penulis masing-masing selesai; tutup semua temuan sebelum merge.
- Slot bebas berikutnya mulai `s5-dnscrypt` setelah salah satu pekerjaan awal siap dibekukan; penulisnya A/B/C yang bukan reviewer crate tersebut. Slot ringan mengerjakan `prep-dhcp` dan audit `harness` (oracle Go, tanpa build Rust berat).
- `prep-config` dan `prep-runtime` Go audit sudah terverifikasi (`caa086ca`/`4b92f01c`), tetapi mappings list residual cases; review dan integrasi setelah wave1. Koordinator menangani integrasi, tanpa mengedit crate milik penulis.
- Untuk scope berikutnya, terus rotasikan 3 subagent mengikuti dependensi di bagian 5. Satu agen dapat berganti tugas hanya sesudah commit dan handoff tugas sebelumnya. Tidak ada self-review.

### Brief wajib untuk setiap subagent

Sertakan semua butir berikut pada setiap tugas:

1. Sebutkan branch/worktree dan batas crate/oracle yang boleh diedit. Dilarang mengedit crate lain, root Cargo manifest, rekaman, atau frontend; laporkan kebutuhan lintas-scope ke koordinator.
2. Ikuti siklus 10 langkah `../PROMPT.md` §8: klaim scope; baca seluruh Go dan tes relevan; rekam oracle termasuk error; port tes dan pastikan gagal dahulu; implementasikan; buktikan 0 beda; fuzz; gate; benchmark jika jalur query dan dijadwalkan solo; review oleh orang/agen lain; commit serta perbarui handoff crate.
3. Set `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2`. Satu tugas berat per agen. Catat command persis, seed, durasi, jumlah kasus, beda, exit code, dan tes yang belum berjalan.
4. Jalankan `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, dan `cargo check --workspace --target aarch64-unknown-linux-gnu` dari workspace Rust setelah perubahan scope. Fuzz parser/aturan/config/paket DNS setidaknya 600 detik pada tahap ini.
5. Gunakan localhost, port tinggi, stub lokal, dan `rootlesskit unshare -nm` untuk namespace. Pakai direktori sementara unik dan bersihkan setelah tes; inode `/tmp` pernah habis. Tanpa sudo. Jangan jalankan Go dengan `--update`, `POST /control/update`, `autofix`, atau `set_static_ip`.
6. Commit lokal per modul (`wip:` bila bukti belum lengkap), tanpa attribution trailer, tanpa push. Selalu perbarui `HANDOFF.md` crate. Update progres maksimal 5 baris; laporan akhir agen maksimal 10 baris dengan `PASS`, `ISSUES`, atau `BLOCKED`, commit, perintah/hasil, dan sisa tes.

## 5. Jalur kerja dari posisi ini sampai akhir

### Gelombang 1: selesaikan dan gabungkan kode yang sudah ada

**bbolt, scope 3b**

- Jalankan dari worktree `s-bbolt/rust`: `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-bbolt --test gob decode_same_as_go -- --exact --nocapture`.
- Verifikasi ulang `real_stats_db` dengan `bin/ageddata` pada ukuran halaman 4096, 8192, 16384, 65536. Audit kesetaraan tes upstream `go.etcd.io/bbolt@v1.5.1`, khususnya common/freelist; port tes yang terlewat tanpa melemahkan tes.
- Gate penuh dan review independen. Saat merge pertama, rekonsiliasi `rust/Cargo.lock`. Pertahankan semua entri `rust/KNOWN_BUGS.md` di branch utama (termasuk entri `agh-dnsmsg`/`agh-sys`) dan tambahkan catatan decoder gob `[]countPair`; jangan menimpa catatan lama.

**urlfilter, scope 2**

- Audit seluruh tes DNS/filter Go `github.com/AdguardTeam/urlfilter@v0.23.4`, termasuk `rules/match_test.go`, `dnsengine_test.go`, regex, Unicode, hosts, dan `$badfilter`. Wajib cek ADR-006 dan ADR-013.
- Tambah tes port yang kurang, jalankan `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-urlfilter --test oracle -- --nocapture`, ukur waktu dan memori per aturan. Benchmark `rust/oracle/urlfilter/bench.go` lawan `cargo run --release -p agh-urlfilter --example measure` harus dijadwalkan solo oleh koordinator.
- Gate dan review independen sebelum merge.

**dnsproxy dasar, scope 3**

- Periksa source branch aktual; jangan mengandalkan nomor baris snapshot. Bereskan ketidakcocokan field `Request::custom_upstream` dan `Routes::validate_private` lalu pastikan compile.
- Port UDP, TCP, cache, upstream plain dan 3 mode (`load_balance`, `parallel`, `fastest_addr`), rate limit, fallback, DNS64, EDNS, pending/coalescing, source IP UDP, dan ID upstream acak dari OS. `fastest_addr` harus memilih di antara beberapa kandidat lewat probe TCP dengan stub localhost port tinggi.
- Uji oracle dan behaviour 0 beda, audit tes Go `dnsproxy@v0.87.1`, fuzz 600s, gate, benchmark jalur query solo oleh koordinator, review independen.

**DNSCrypt, bagian scope 5 yang tidak menunggu scope lain**

- Lengkapi `agh-dnscrypt` (library Go `dnscrypt v0.0.3`): sertifikat, klien, server, parser stamp `sdns://`. Pertahankan dependency yang sudah dikunci di manifest/ADR-017 kecuali ada bukti teknis kuat dan koordinasi.
- Uji interoperabilitas Go client ↔ Rust server dan Rust client ↔ Go server melalui UDP dan TCP untuk kedua construction. Tambahkan oracle/tes test-first, fuzz 600s, gate, review independen.

**Oracle dan persiapan**

- `prep-dhcp`: oracle matrix dan spec sudah commit `9e36a917`; verifikasi independen sebelum merge. Scope Rust `agh-dhcp` masih perlu port/parity dan smoke test DHCP v4/v6 veth memakai `rootlesskit unshare -nm` saat namespace bisa berjalan.
- `harness`: Go package tidak punya test functions; catat hasil compile dan uji upstream fastip high-port. Pertahankan skenario Go-Go satu-kandidat. Jangan mencoba positive probe yang mengakses port 80/443 karena prompt §7 melarang port <1024; tandai integration probe BLOCKED dan jangan ubah rekaman agar hasil cocok.
- Config/runtime Go tests + vet sudah dijalankan dan dicatat pada branch audit commits. Sebelum merge, review residual mappings dan pastikan Rust parity work later closes every in-scope row.

Merge hanya sesudah review bersih, urutan: **bbolt → urlfilter → dnsproxy → DNSCrypt → prep-config/prep-runtime/prep-dhcp/harness**. Sesudah setiap merge, periksa konflik, jalankan `cargo test --workspace`, lalu gate integrasi sebelum merge selanjutnya. Perbarui HANDOFF/MAP/FEATURES/REPORT dengan keadaan dan bukti nyata.

### M1: benchmark wajib sebelum Scope 4

Bangun binary irisan tipis `agh-slice` (DNS codec + urlfilter + dnsproxy UDP/TCP + cache). Saat **tidak ada build/fuzz lain**, jalankan:

```bash
python3 rust/bench/bench.py go=bin/agh-go goslice=bin/goslice rust=<bin> --lists both --rounds 5
```

Gunakan `taskset`, pengukuran bergantian, dan skenario sesuai ADR-019. Rust wajib mengalahkan **Go penuh dan goslice** pada CPU/query, p50, p99, QPS, dan RSS untuk gate M1. Kalau ada metrik gagal, profiling dan perbaikan wajib sebelum Scope 4; jangan mengganti skenario.

### Gelombang 2: scope 4–7

- Scope 4 `agh-config` + `configmigrate`: YAML/schema penuh sampai 35, migrasi tiap versi lama dan jalur langsung; pakai oracle `rust/oracle/config`.
- Scope 4 `agh-net` + `agh-user`: port `aghnet`, `aghtls`, `aghuser`, sessions.db lewat agh-bbolt, TLS cert dan reload watcher.
- Scope 5 di `agh-dnsproxy`: DoT, DoH HTTP/1.1, HTTP/2, HTTP/3, DoQ, plus integrasi DNSCrypt. Ikuti ADR-018: tanyakan pengguna sebelum menolak cipher CBC pada `override_tls_ciphers`; lanjutkan scope lain sementara jika keputusan itu belum dibutuhkan.
- Scope 6 `agh-dhcp`: DHCPv4/v6, route/lease, tes nyata dalam namespace veth.
- Scope 7 `agh-filtering`: filtering/rule list/rewrites/hashprefix/safesearch/blocked services; SafeBrowsing dan parental memakai stub lokal.
- Oracle persiapan scope 12 boleh dikerjakan paralel oleh slot yang tidak sedang compile. Hormati dependensi dan satu penulis per crate.

### Gelombang 3: scope 8–10

- Scope 8 `agh-client`: whois, ipset (namespace), client, menunggu filtering dan DHCP sesuai dependency.
- Scope 9: `agh-querylog` dan `agh-stats`; pisahkan crate/tugas jika slot tersedia.
- Scope 10 `agh-dnsforward`: satu pemilik pipeline, port sesuai urutan sembilan tahap Go di `internal/dnsforward/requesthandler.go:33`: initial, DDR, DHCP hosts, DHCP addrs, filter request, upstream, filter response, ipset, querylog/statistik.
- Setelah itu ulang benchmark DNS solo. CPU per query wajib di bawah Go; tangani regresi sebelum scope 12.

### Gelombang 4: scope 12 `agh-home`

Koordinator terlebih dahulu membuat kerangka crate dan `lib.rs`, mux HTTP harus mengikuti perilaku Go `net/http` (ADR-003). Bagi file/module tanpa overlap di tiga subagent:

1. Auth, sesi, instalasi, profil, mobileconfig.
2. Route DNS, filtering, clients, access, rewrite, blocked services.
3. Querylog, stats, DHCP, TLS, status/update, main/CLI, sinyal, log file dan aset frontend tertanam.

Koordinator mengurus integrasi antar modul. Jangan mengubah `client_v2/`; pakai aset `client_v2/build/static` yang ada/di-build sesuai instruksi repo. Jalankan `rust-anything app replay`, `installdiff.py`, `authdiff.py`, dan `netnsdiff.py`; target 100% atau 0 beda.

### Gelombang 5: scope 13 dan bukti final

Atur resource secara berurutan supaya benchmark tidak bertabrakan:

- `dnsdiff`: ≥1.000.000 query dan semua kasus tetap, 0 beda untuk UDP, TCP, DoT, DoH, DoQ, DNSCrypt.
- Fuzz diferensial 1 jam per parser, 0 crash dan 0 beda. Catat tiap parser, seed, durasi dan jumlah kasus.
- Soak 2 jam dengan trafik campuran sambil reload filter/config: 0 panic, 0 jawaban salah, RSS stabil.
- `rust-anything app replay` 100%, `gate` tanpa flag pelonggar; `installdiff.py`, `authdiff.py`, `netnsdiff.py` 0 beda.
- Migrasi semua skema 0..35 dan uji baca/tulis silang Go↔Rust untuk AdGuardHome.yaml, sessions.db, stats.db, leases.json, querylog.json.
- Playwright `client_v2/tests/e2e` lulus pada backend Rust tanpa edit `client_v2/`.
- DHCPv4/v6 teruji di namespace veth dengan `rootlesskit unshare -nm`.
- Gate bersih: fmt, clippy `-D warnings`, semua tes, `cargo deny`, `cargo audit`, `cargo check --workspace --target aarch64-unknown-linux-gnu`. Binary berjalan tanpa Go, Node, atau file dari `Adguardhome/`.
- Benchmark final berjalan sendirian: ≥5 putaran bergantian, median, `taskset`; semua skenario (list nyata, satu klien, DoT, DoH, cache hit/miss, blocked), ukur p50/p99/QPS/RSS idle dan sesudah 100.000 domain diblokir. Catat konfigurasi dan output mentah.
- Audit semua tes Go di scope atau dokumentasikan pengecualian satu per satu. Verifikasi 447/447 fitur; review independen akhir bersih.

## 6. Syarat akhir yang harus dibuktikan di REPORT.md

Jangan centang berdasarkan ingatan atau laporan agen. Simpan perintah persis, output/angka, commit sumber, dan kondisi run di `rust/REPORT.md`.

- Semua 447 baris `FEATURES.md` memiliki kasus yang lulus.
- Semua tes Go dalam scope punya padanan Rust lulus atau pengecualian satu per satu dengan alasan.
- DNS paritas 0 beda pada ≥1 juta query serta kasus tetap untuk UDP/TCP/DoT/DoH/DoQ/DNSCrypt.
- App replay 100%, gate tanpa pelonggar, install/auth diff 0.
- Semua migrasi config sama dengan Go; config dan data Go/Rust terbaca silang.
- Playwright E2E lulus tanpa perubahan frontend.
- DHCPv4/v6 di network namespace/container, bukan jaringan asli.
- Fuzz 1 jam per parser 0 crash/beda; soak 2 jam 0 panic/jawaban salah dan RSS stabil.
- fmt, clippy, test, cargo deny, cargo audit, dan target aarch64 bersih.
- Binary mandiri tanpa Go, Node, dan file dari repo Go.
- Performa semua skenario: p50/p99 tidak lebih lambat dari Go; QPS hit/blokir ≥ Go; RSS idle < Go; RSS setelah 100k blocked domain ≤150 MB. Target: p99 hit/blokir ≤50% Go, QPS ≥1,5×, RSS idle ≤20 MB, RSS setelah blokir ≤60 MB. Ukur Go/Rust berselang-seling sedikitnya 5 putaran median dengan taskset. Jangan mengubah skenario supaya lolos.

## 7. Izin, blocker, dan disiplin akhir

- Jangan meminta konfirmasi untuk pekerjaan biasa yang sudah diizinkan. Jangan push, publish, pakai sudo, port di bawah 1024, memasang service, atau mengubah mesin. Jangan pakai flag pelonggar `--accept-*`, `--force`, `--float-tolerance`, `waive`, atau `attest`.
- Perubahan perilaku yang terlihat pengguna butuh izin menurut `../PROMPT.md` §11. Keputusan cipher CBC ADR-018 ditanyakan sebelum mengubahnya. Perubahan quoting/escaping argumen skrip service `agh-sys` juga menunggu izin. Kerjakan scope lain yang independen dahulu dan gabungkan pertanyaan izin bila keduanya menjadi blocker.
- Jika pendekatan sama gagal tiga kali, hentikan pendekatan, cari akar masalah, lalu tandai `BLOCKED` dengan bukti. Kerjakan scope tidak bergantung padanya. Berhenti meminta pengguna hanya jika semua sisa kerja terblokir/membutuhkan izin atau pengguna bilang “stop/save”.
- Jika pengguna meminta stop: hentikan semua subagent dan job tugas, commit `wip:` di tiap worktree kotor, update HANDOFF/MAP/REPORT, dan pastikan tidak ada proses tugas tertinggal.
- Perbarui `rust/HANDOFF.md`, `rust/MAP.md`, `rust/FEATURES.md`, dan `rust/REPORT.md` sesudah merge/bukti baru. Jangan pernah menghapus atau melemahkan tes, mengubah rekaman, menulis jawaban oracle ke implementasi, atau menelan error.
- Katakan **selesai** hanya saat semua syarat §6 terbukti. Jika masih ada sisa, tulis status dan bukti blocker dengan jujur lalu teruskan pekerjaan yang masih bisa dilakukan.
