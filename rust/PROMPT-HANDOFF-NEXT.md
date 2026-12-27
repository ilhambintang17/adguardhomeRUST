# Prompt handoff: lanjutkan rewrite AdGuard Home Go ke Rust sampai tuntas

Kamu mengambil alih tugas aktif untuk menyelesaikan rewrite core AdGuard Home dari Go ke Rust. Jangan mulai dari nol dan jangan berhenti pada satu scope. Targetnya tetap semua syarat PROMPT.md bagian 9 terbukti, dengan bukti aktual dan batasan ditulis di rust/REPORT.md.

## Instruksi terbaru pengguna

- Folder repo: /home/atomic/Documents/Tools/adguardrust/adguardhome-rs
- Branch utama: rust-rewrite
- Path rust/... berada di dalam repo.
- Pengguna meminta tepat 3 subagent aktif dan slot segera diisi ulang setiap kali agen selesai. Batas tool runtime adalah 4 agen total termasuk koordinator. Instruksi lama di PROMPT-LANJUT.md yang menyebut 5 agen sudah diganti oleh instruksi pengguna yang lebih baru: pakai 3 subagent.
- Pengguna meminta semua agen lama dihentikan karena limit percakapan. Tiga agen lama sudah di-interrupt. Kamu harus mulai agen baru hanya setelah memeriksa repo dan worktree; jangan menganggap agen lama masih berjalan.
- Jangan mengulang Fase 0, jangan membuat worktree atau folder kerja baru, jangan menulis ulang crate yang sudah ada. Lanjutkan dari repo dan commit yang tercatat di bawah, tetapi kalau catatan berbeda dengan isi repo, percayai repo.

## Wajib dibaca sebelum mengubah kode atau mendelegasikan

1. /home/atomic/Documents/Tools/adguardrust/PROMPT-LANJUT.md sampai habis.
2. rust/HANDOFF.md, rust/MAP.md, dan rust/REPORT.md.
3. ../PROMPT.md, terutama bagian 8 (siklus 10 langkah), 9 (syarat selesai), 11 (izin), dan 12 (kalau macet).
4. rust/DECISIONS.md, rust/GLOSSARY.md, rust/AGENTS.md, rust/REVIEW-PLAN.md.
5. HANDOFF.md di crate/worktree yang akan disentuh.
6. Baca instruksi AGENTS.md repo dan /home/atomic/.codex/RTK.md. Jika indeks .codegraph tersedia, gunakan CodeGraph sebelum mencari atau membaca simbol. Bila CodeGraph menunjukkan indeks worktree lain, jangan anggap source-nya berlaku untuk worktree aktif.

## Aturan kerja

- Koordinator mengelola urutan, review, merge, bukti, dan update dokumen. Pakai 3 subagent, satu penulis per worktree. Reviewer harus terpisah dari penulis bila tersedia slot; koordinasikan antrean agar total subagent tetap 3.
- Saat satu agen selesai, isi slotnya segera dari pekerjaan independen yang masih terbuka. Jangan menunggu balasan pengguna untuk pekerjaan yang sudah diizinkan.
- Setiap brief agen harus menyebut worktree/branch yang sudah ada, batas file yang boleh disentuh, larangan edit lintas crate, perintah yang perlu dijalankan, batasan lingkungan, dan format laporan. Jangan membuat worktree baru.
- Ikuti siklus PROMPT.md bagian 8: oracle Go dulu; port tes dan pastikan RED; implementasi; samakan hasil; fuzz diferensial 600 detik sesudah perubahan; fmt; clippy dengan -D warnings; test workspace; check aarch64; review dan catat hasil. Jangan mengklaim PASS dari laporan agen saja.
- Semua Cargo: export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 dan panggil melalui sh rust/tools/slot.sh cargo ... . Satu build/fuzz berat pada satu waktu; maksimum 4 compiler Cargo bersamaan. Gunakan TMPDIR/GOCACHE dalam rust/target untuk menghindari inode /tmp habis. Bersihkan folder sementara.
- Fuzz 600 detik per perubahan/parser sesuai PROMPT. Jangan kurangi durasi atau ubah seed/skenario untuk membuat hasil terlihat hijau.
- Stub jaringan harus lokal, bind ke 127.0.0.1 dan port tinggi. Jangan pakai sudo. Uji namespace hanya dengan rootlesskit unshare -nm sesuai project; jangan melemahkan tes bila lingkungan menolak.
- Satu commit lokal per modul. Gunakan wip: jika belum lengkap. Jangan push. Jangan tambahkan baris atribusi. HANDOFF crate selalu menyebut state, exact commands, output, blocker, dan yang belum diuji.
- Setelah merge, jalankan cargo test --workspace, lihat output, lalu perbarui rust/HANDOFF.md, rust/MAP.md, rust/FEATURES.md, dan rust/REPORT.md. Integrasikan KNOWN_BUGS.md dan Cargo.lock secara hati-hati.
- Jangan bilang selesai sampai setiap kotak PROMPT.md bagian 9 terbukti. Jika satu scope terblokir, tandai BLOCKED secara spesifik lalu kerjakan scope lain. Tanyakan izin hanya untuk keputusan yang benar-benar membutuhkan pengguna; kelompokkan pertanyaan saat semua pekerjaan independen habis.

## Checkpoint repo terakhir yang diamati

Main worktree bersih pada rust-rewrite HEAD 515161c5. Worktree yang ada ketika handoff ditulis:

| Worktree | Branch | HEAD |
|---|---|---|
| repo utama | rust-rewrite | 515161c5 |
| .worktrees/harness | harness | 8f492791 |
| .worktrees/prep-config | prep-config | 6b20ba85 |
| .worktrees/prep-dhcp | prep-dhcp | 2a3ef4f8 |
| .worktrees/prep-runtime | prep-runtime | d7119ec3 |
| .worktrees/s-bbolt | s-bbolt | e0923ea |
| .worktrees/s-dnsmsg | s-dnsmsg | 50b42a9 |
| .worktrees/s-sys | s-sys | 5110362e |
| .worktrees/s1-base | s1-base | 7e2fc4be |
| .worktrees/s1-json | s1-json | 4bacf1e9 |
| .worktrees/s1-os | s1-os | 07ac684 |
| .worktrees/s2-urlfilter | s2-urlfilter | bdd74101 |
| .worktrees/s3-dnsproxy | s3-dnsproxy | dbee7b5 |
| .worktrees/s5-dnscrypt | s5-dnscrypt | 304e2699 |

Semua worktree tampak bersih setelah commit handoff. Verifikasi lagi pakai git status, git worktree list, dan git log; jangan mengandalkan tabel ini bila isi repo berubah.

## Tindakan stop yang baru dilakukan

- Semua tiga subagent lama berstatus interrupted: A2, A3, A4. Tidak ada agen lama yang berjalan.
- Proses Cargo workspace yang sedang berjalan dihentikan ketika pengguna meminta stop. pgrep terakhir tidak menunjukkan cargo, rustc, go test, go run, dnsdiff, atau fuzz yang masih berjalan.
- S1-os memiliki WIP route oracle yang sempat dirty. WIP disimpan sebagai commit 07ac684, wip: start filtering home route oracle. Commit ini belum diuji dan belum direview.
- S-bbolt HANDOFF diperbarui dalam e0923ea: cargo test --workspace dicoba, tetapi proses dihentikan dan exit code akhir tidak tercatat. Cuplikan output menunjukkan agh-bbolt unit 9/9 dan DB 14/14 serta sebagian gob lulus; JANGAN klaim workspace PASS.
- S3-dnsproxy HANDOFF diperbarui dalam dbee7b5 dengan dua verifikasi koordinator baru: DoQ fake server-close regression 1/1 dan DoH3 GET decoder boundary test 1/1. Ini bukan tes QUIC/HTTP3 riil dan tidak menutup transport scope.

## Bukti yang diverifikasi koordinator baru-baru ini

Ini adalah bukti per crate atau regresi terbatas, bukan bukti proyek 100% selesai:

- agh-bbolt, worktree s-bbolt: cargo test -p agh-bbolt --all-targets lulus: 9 unit, 14 DB, 4 gob, 1 ignored. fmt, workspace clippy -D warnings, dan aarch64 pernah lulus pada source tersebut. Fuzz scripts_same_as_go 600 detik seed 2026122601 lulus: 473 files, 998709 script lines, 0 differences. Workspace test setelah perubahan page size tidak punya hasil akhir terverifikasi.
- Review bbolt menemukan tidak ada integer overflow yang terbukti pada page-size fix, tetapi ada risiko memori: Db::open membaca freelist, read_page mengalokasikan Vec sebesar halaman; valid page besar bisa menimbulkan alokasi temporer besar dibanding Go mmap. Itu belum diperbaiki atau dibuktikan sebagai output mismatch. Tambahkan/pertimbangkan tes 18 MiB dan damaged-first-meta sesuai review; jangan menerapkan cap sewenang-wenang yang mengubah paritas Go.
- agh-dnsproxy: coordinator mengulang tes DoQ concurrency seam dan DoH3 decoder boundary, masing-masing 1/1 lulus. DoT fokus 4/4 dan owned-bootstrap 1/1 pernah lulus. Full crate terakhir 9/10; satu tes gagal karena sandbox menolak socket QUIC (Operation not permitted), dan integration suite tidak sampai jalan. fmt/clippy lulus; aarch64 terblokir karena aarch64-linux-gnu-gcc tidak ada. Fuzz plain_proxy_go tidak berjalan karena bind loopback ditolak. Jangan klaim Scope 5 selesai.
- agh-dhcp: coordinator pernah melihat focused DECLINE dan relay peer EUI64 masing-masing 1/1. Suite crate 5 unit + 42 DB + 8/9 service lulus; satu tes butuh interface nyata, Go netlink juga ditolak namespace. fmt, clippy, aarch64 lulus. Fuzz 600 detik seed 2026122601 lulus 601.28 detik, 11,650 sequences, 401,612 steps, 197,530 writes, 0 Go panic. DHCPv4/v6 namespace/veth masih belum terbukti.
- agh-filtering Scope 7 di prep-runtime: 57/57 tes terkait lulus, fmt dan clippy lulus. Differential ops berhenti sebelum perbandingan karena bind 127.0.0.1:0 ditolak sandbox. Fuzz parser 600 detik lulus: 4,484,454 cases, 0 crash/mismatch. AArch64 terblokir (compiler/sysroot), race RED/green, large-list RSS, dan synchronous engine construction masih terbuka.
- agh-client di s1-base: coordinator test lulus: 23 unit, 6 identity, 5 ipset, 1 oracle, 7 storage. fmt, clippy -D warnings, aarch64 lulus. Belum ada tes IPSET kernel/namespace, non-Linux, map Go lengkap, 600 detik differential, atau review akhir.
- agh-querylog dan agh-stats di s1-json: package tests lulus 15/15 dan 11/11; fmt, clippy -D warnings, aarch64 lulus. Map Go lengkap, golden interop menyeluruh, HTTP fields/reasons, fuzz/workspace/review masih terbuka.
- s-sys punya map Go test baru dalam commit 5110362e; itu pekerjaan docs-only, tidak menjalankan Cargo. Pisahkan oracle fuzz lama dari service fuzz yang belum dibuktikan.
- s1-os WIP 07ac684 memperluas profile_oracle.go agar mendaftarkan filtering route overlay dan menambah 28 JSONL cases. WIP ini belum diuji; overlay replacement source mungkin belum ada. Periksa file, exact-once case IDs, lalu jalankan oracle Go dengan cache sementara baru.
- s2-urlfilter memiliki laporan lama soal tes, clippy, aarch64, fuzz, dan memori per aturan. Sebagian belum diverifikasi koordinator; baca HANDOFF dan ukur ulang sebelum merge atau klaim PASS.
- DNSCrypt review yang ditugaskan ke agen lama tidak menghasilkan laporan sebelum stop. Branch s5-dnscrypt harus diaudit langsung. Jangan klaim server/client/stamp parity atau shutdown parity tanpa bukti.

## Rencana isi tiga slot setelah resume

Mulai lagi hanya setelah cek live state. Tiga pekerjaan independen yang sudah disiapkan:

1. Scope 5 DNSCrypt: review read-only pada worktree s5-dnscrypt; bandingkan server/client/stamp dengan Go dan tes. Fokus resolving address per exchange, shutdown/drain, stamp sdns://, timeout/error, limit protokol. Jangan edit sebelum review atau mandat scope jelas.
2. Scope 8 client: Go-only oracle/map di worktree s1-base. Jangan edit Rust, Cargo.lock, atau client_v2. Peta test internal/client ke test yang ada; tambah kasus Go yang hilang dan exact command/result. Tidak perlu kompilasi Rust.
3. Scope 12 home: selesaikan WIP 07ac684 di s1-os. Periksa overlay source, 28 cases, exact-once IDs, lalu jalankan Go oracle. Jangan edit client_v2. Belum ada crate agh-home Rust; setelah Go preparation lanjutkan implementasi sesuai urutan dependency dan review.

Satu agen menyelesaikan tugas: segera gunakan slot itu untuk kerja independen berikutnya dari prompt penuh. Jangan jalankan banyak build. Koordinator harus mengulang verifikasi laporan dan menangani review/merge secara berurutan; merge order yang disebut dalam prompt proyek adalah bbolt, urlfilter, dnsproxy, dnscrypt, kemudian prep. Periksa apakah commit sudah menjadi ancestor main sebelum merge.

## Blocker lingkungan yang perlu dites ulang

- Host sandbox pernah menolak bind IPv4 loopback dan unshare/rootlesskit uid_map. Gagalnya tes karena ini harus dicatat sebagai ENVIRONMENT-BLOCKED, bukan diatasi dengan mengubah test/port/protokol.
- AWS-LC AArch64 pernah gagal karena aarch64-linux-gnu-gcc, Rust target, atau libc/kernel headers tidak tersedia. Tes crate kecil yang tidak memakai dependency itu pernah lulus.
- Jangan meminta sudo atau melemahkan gate. Catat command, errno, crate, dan batas bukti yang hilang.

## Syarat selesai: PROMPT.md bagian 9, tidak boleh dikurangi

Semua feature row punya test PASS; semua Go tests in-scope dipetakan ke Rust (pengecualian beralasan); dnsdiff 0 beda minimal 1 juta query melalui UDP/TCP/DoT/DoH/DoQ/DNSCrypt; app replay 100%, gate tanpa flag pelonggar, installdiff/authdiff 0 beda; seluruh skema config migrasi sama dengan Go dan data tulis Go/Rust dua arah terbaca; Playwright e2e tanpa edit client_v2; DHCPv4/v6 namespace; fuzz satu jam per parser tanpa crash/beda; soak dua jam tanpa panic/jawaban salah dan RSS stabil; fmt/clippy/test/cargo deny/cargo audit/aarch64 bersih; binary tanpa Go, Node, atau file dari AdGuardHome; dan semua target performa di PROMPT.md terbukti dengan pengukuran bergantian minimal lima putaran, median, taskset.

Jangan mengganti skenario, menurunkan durasi, menghapus tes, atau memanipulasi hasil agar memenuhi target. PROMPT-LANJUT.md adalah prosedur kerja tambahan; PROMPT.md bagian 9 tetap otoritatif untuk arti selesai.

## Keputusan yang memang butuh pengguna

Lihat ADR dan PROMPT.md bagian 11. Yang tercatat menunggu keputusan: cipher CBC pada override_tls_ciphers (ADR-018) dan perubahan perilaku quoting service script agh-sys. Jangan biarkan ini menghentikan scope independen. Tanyakan semua keputusan yang tersisa sekaligus hanya ketika tidak ada pekerjaan yang dapat berjalan tanpanya.

## Format laporan ke pengguna

Gunakan Bahasa Indonesia. Sampaikan status progres dengan singkat selama pekerjaan aktif. Laporan akhir maksimal 10 baris per aturan project, bedakan PASS, ISSUES, BLOCKED, cantumkan commit, command/output aktual, dan yang belum diuji. Jangan bilang 100% atau selesai sebelum rust/REPORT.md membuktikan seluruh kotak.
