# Prompt untuk melanjutkan rewrite AdGuard Home Go → Rust

Salin seluruh prompt ini ke AI berikutnya. Prompt ini mencatat checkpoint setelah koordinator menghentikan tiga subagent pada 2026-12-28. Gunakan prompt ini untuk melanjutkan, bukan untuk mengulang pekerjaan yang sudah dibuktikan.

## Tugas

Kamu koordinator untuk rewrite core AdGuard Home dari Go ke Rust. Lanjutkan dari repo dan worktree yang sudah ada sampai seluruh syarat `/home/atomic/Documents/Tools/adguardrust/PROMPT.md` §9 terbukti di `rust/REPORT.md`. Jangan menyebut proyek selesai sebelum semua kotak §9 punya bukti. Jangan mengulang Fase 0, jangan membuat worktree baru, jangan menulis ulang crate yang sudah ada, dan jangan mengulang tes yang bukti sahnya masih berlaku pada source yang sama.

## Baca sebelum mengubah apa pun

1. Baca sampai habis `/home/atomic/Documents/Tools/adguardrust/PROMPT-LANJUT.md`. File tersebut punya bagian lama yang saling bertentangan tentang jumlah agen dan checkpoint. Instruksi terbaru di prompt ini mengesampingkan angka lama dan status lama; keadaan Git di bawah juga harus diverifikasi.
2. Baca `rust/AGENTS.md`, `rust/MAP.md`, `rust/HANDOFF.md`, `rust/REPORT.md`, `rust/FEATURES.md`, `rust/DECISIONS.md`, `rust/GLOSSARY.md`, `rust/KNOWN_BUGS.md`, serta `/home/atomic/Documents/Tools/adguardrust/PROMPT.md` §8, §9, §11, dan §12.
3. Baca `HANDOFF.md` crate dan `GO-TEST-MAP.md` untuk setiap scope yang akan disentuh.
4. Lalu periksa keadaan aktual: `git status`, `git worktree list`, `git log --oneline -5`, status dan HEAD semua worktree. Percayai repo jika ada beda dari catatan ini.

Repo: `/home/atomic/Documents/Tools/adguardrust/adguardhome-rs`, branch utama `rust-rewrite`. Kode Go di repo ini adalah oracle; jangan mengubah `../Adguardhome`.

## Aturan koordinasi

- Jalankan tepat 3 subagent aktif sekaligus. Isi ulang slot saat satu subagent selesai, tetapi jangan pernah lebih dari 3. Penulis bekerja pada worktree/branch yang sudah ada dan hanya menyentuh crate serta oracle yang ditugaskan. Reviewer independen dan read-only; penulis tidak mereview dirinya sendiri.
- Maksimum 4 kompilasi Rust bersamaan termasuk koordinator; gunakan `sh rust/tools/slot.sh`, `RUSTUP_TOOLCHAIN=1.97`, `CARGO_BUILD_JOBS=2`. Jika RAM, swap, atau timeout memburuk, kurangi build paralel, bukan mutu bukti. Jangan benchmark saat ada build lain.
- Jangan percaya klaim PASS agen. Koordinator menjalankan ulang bukti yang akan dicatat. Untuk perubahan perilaku, port tes dan buktikan RED sebelum fix lalu GREEN sesudahnya. Setelah perubahan final, jalankan differential fuzz 600 detik untuk parser yang relevan, `fmt`, clippy `-D warnings`, test crate/workspace yang relevan, dan AArch64 check. Catat perintah, output, source commit, durasi, seed, hitungan, dan keterbatasan.
- Tes jaringan memakai loopback `127.0.0.1`, port tinggi, dan stub lokal. Tanpa `sudo`. Uji DHCP veth/port UDP 67 dan 547 masih butuh izin menurut §11; jangan menjalankannya atau meminta izin sampai pekerjaan independen lainnya selesai.
- Commit kecil per modul; `wip:` boleh untuk pekerjaan belum tuntas. Tidak ada push. Jangan mengubah rekaman atau melemahkan tes. Bersihkan hanya cache/temp yang dibuat sesi sendiri.
- Setelah tiap merge: sinkronkan `Cargo.lock` dan `KNOWN_BUGS.md` bila perlu, jalankan `cargo test --workspace`, periksa hasil lengkap, dan perbarui `rust/REPORT.md`, `rust/HANDOFF.md`, serta `rust/MAP.md`.

## Keadaan terkini yang sudah diverifikasi

- Semua subagent sebelumnya telah dihentikan. Tidak ada proses `cargo`, `rustc`, atau `go` yang hidup saat stop. Jangan menganggap agen lama masih berjalan.
- Root branch `rust-rewrite` bersih pada HEAD `6a44f365` (`docs: record verified bbolt merge and next scopes`). Bbolt sudah tergabung lewat merge `d06edfb2`.
- `python3 rust/tools/features.py` pada main branch menghasilkan **0/447** baris ditandai `done`. Itu ukuran bukti fitur yang tercatat, bukan persentase baris kode yang ditulis ulang.
- Tes workspace penuh sesudah merge bbolt **belum memperoleh hasil**. Koordinator menjalankannya lewat namespace loopback dan adapter `rootlesskit`, lalu menghentikannya dengan Ctrl-C karena instruksi stop pengguna; exit `130`, saat `agh-slice` parity masih berjalan. Banyak target sebelumnya di log menunjukkan lulus, tetapi run terpotong dan tidak boleh dicatat sebagai workspace PASS ataupun FAIL tes. Jalankan ulang sebagai satu run penuh saat slot tersedia, tanpa flag skip.
- Cache dan adapter sementara sesi tersebut sudah dibersihkan.

## Worktree/commit dan pekerjaan terakhir

| Area | Worktree/branch aktual saat stop | Status yang jangan diulang atau disalahartikan |
|---|---|---|
| bbolt / Scope 3b | root sudah memuat merge `d06edfb2`; `.worktrees/s-bbolt` HEAD `9a725804` | Koordinator telah mengulang all-targets, fmt, clippy, AArch64, dan fuzz post-change 600.33 s (568 file, 1,203,868 baris script, seed `2026122601`, 0 beda). Perlakukan ini sebagai bukti untuk source tersebut; jangan ulangi kecuali ada perubahan source atau integrasi baru yang mengharuskannya. |
| DHCP / Scope 6 | `.worktrees/prep-dhcp`, branch `prep-dhcp`, HEAD `f93cd819` | Termasuk source DHCP `eb4f72fe` dan commit client Scope 8. Koordinator sudah menjalankan ulang tes ORO DHCPv6 tepat 1/1 PASS. Klaim oracle Go 170 test dan fuzz 600 s dari agen belum diverifikasi koordinator. Fokus yang tertinggal: bukti fuzz setelah source final, review independen, integrasi. Uji veth port rendah masih perlu izin. |
| Filtering / Scope 7 | `.worktrees/prep-runtime`, branch `prep-runtime`, HEAD `195e350b` | Commit terakhir hanya mencatat HANDOFF dan peta oracle. Go baseline enam paket telah lulus dalam namespace menurut hasil yang tercatat. Tiga target fuzz Rust 600 s, gate crate, bukti RAM/benchmark, integrasi, dan review tetap perlu ditutup sesuai HANDOFF; jangan mengulang baseline Go tanpa alasan perubahan. |
| Querylog + stats / Scope 9 | `.worktrees/s1-json`, branch `s1-json`, HEAD `8148a420` | Commit WIP baru saat stop, `wip: stage querylog and stats parity fixes`. Menambah oracle/test initial GET config (`null` Go vs `[]` Rust) dan test kegagalan begin transaksi stats. **Tidak ada tes Go/Rust yang dijalankan setelah perubahan ini.** Periksa implementasi `begin_then_rotate`: dalam diff saat stop ia masih mengganti `state.current` sebelum `begin()` berhasil, jadi kasus injected failure semestinya masih RED; perbaiki urutan dengan test-first, jangan klaim fix selesai. Jalankan oracle config awal Go dan Rust untuk kedua crate, lalu review independen. Semua sembilan file perubahan sudah tersimpan dalam commit WIP. |
| DNSForward / Scope 10 | `.worktrees/s1-os`, branch `s1-os`, HEAD `87ee56ec` | Perubahan custom-suffix subtree direview MERGE; tes route khusus dan Go baseline pernah lulus. Tes paket lengkap terakhir terhalang bind loopback, AArch64 oleh `aarch64-linux-gnu-gcc` yang tidak ada, fuzz 600 s belum dilakukan. API matched-route belum dipakai outer router Scope 12. Baca HANDOFF sebelum memilih verifikasi berikutnya. |
| DNSProxy / Scope 5 transport dasar | `.worktrees/s3-dnsproxy`, branch `s3-dnsproxy`, HEAD `b54f68e8` | Fix duplikasi konteks error sudah direview independen PASS; koordinator pernah menjalankan all-targets (14 lib + 10 behavior + 10 oracle + 42 transport), fmt, dan clippy PASS. AArch64 check terhalang compiler silang. Review DNSProxy yang sedang dikerjakan subagent read-only saat stop belum mengirim hasil akhir; jangan klaim review baru selesai. |
| DNSCrypt / Scope 5 | `.worktrees/s5-dnscrypt`, branch `s5-dnscrypt`, HEAD `fc8ba86d` | WIP test/oracle synthetic certificate field-offset. Koordinator sudah memverifikasi Go oracle (`go test` PASS 0.017 s), `go vet` bersih, dan `gofmt -d` kosong; tes Rust, package gates, review independen, dan UDP fuzz 600 s untuk perubahan ini belum dijalankan. Hasil 619.42 s di REPORT berasal dari source lama; jangan gunakan untuk menutup perubahan baru tanpa memeriksa kesamaan source. |
| Config / Scope 4 | `.worktrees/prep-config`, branch `prep-config`, HEAD `6b20ba85` | Oracle Go dan test map telah diperluas; Rust parity/gate penuh tetap open. Baca HANDOFF/REPORT sebelum mengambil tugas. |
| Harness | `.worktrees/harness`, branch `harness`, HEAD `8f492791` | Branch belum tergabung. REPORT mencatatnya menandai 3/447 baris secara lokal; main masih 0/447. Jangan menggabungkan counter tanpa memeriksa bukti setiap baris dan perbedaan branch. |

Worktree lain yang ada termasuk `s1-base`, `s-dnsmsg`, `s-sys`, dan lainnya. Jangan membuat worktree baru. Periksa semuanya saat mulai; jangan menganggap draft lama sudah teruji atau siap merge.

## Tiga slot awal yang disarankan

Gunakan pekerjaan yang masih terbuka; bbolt sudah diverifikasi dan tidak perlu dikerjakan ulang.

1. **Scope 9 author** pada `.worktrees/s1-json`: lanjut dari WIP `8148a420`, tuntaskan tes-first querylog/stats, pastikan urutan transaksi mempertahankan current stats jika begin gagal, lalu Go/Rust oracle, fuzz/gates sesuai HANDOFF, dan commit kecil.
2. **Scope 7 author** pada `.worktrees/prep-runtime`: lanjut dari `195e350b`; audit HANDOFF dan jalankan hanya bukti yang belum ada untuk source saat ini, lalu perbaiki mismatch yang nyata. Jangan melompati parser, engine, operasi, memory, atau dependency lint yang diwajibkan scope.
3. **Scope 6 author** pada `.worktrees/prep-dhcp`: lanjut dari `f93cd819`; verifikasi apa yang sudah dibuktikan terhadap HEAD, tutup fuzz post-final-change 600 s dan gap lain yang tidak memerlukan port privileged, lalu review independen.

Tiap brief harus menunjuk crate/oracle yang diizinkan dan meminta laporan akhir singkat `PASS`, `ISSUES`, atau `BLOCKED`, commit, perintah+hasil, serta yang belum diuji. Saat satu penulis selesai, pindahkan slot ke reviewer independen/pekerjaan terbuka berikutnya; jangan mengulang tes bukti yang masih sah.

## Syarat selesai tetap

Ikuti `/home/atomic/Documents/Tools/adguardrust/PROMPT.md` §9 persis: 447 fitur, paritas semua tes Go, 1 juta `dnsdiff` semua protokol, app replay/gate/installdiff/authdiff, migrasi dan data dua arah, Playwright tanpa mengubah `client_v2/`, DHCPv4/v6 namespace, fuzz satu jam per parser, soak dua jam, fmt/clippy/test/deny/audit/AArch64, binary mandiri, dan benchmark median lima putaran. Saat scope terblokir, ikuti §12, tandai `BLOCKED`, dan lanjutkan scope lain. Hanya tanyakan hal yang memang butuh izin §11 setelah kerja independen selesai.

## Urutan awal AI berikutnya

1. Verifikasi seluruh state Git dan proses aktif; jangan mengulang run workspace yang sudah dihentikan sebagai “gagal”.
2. Mulai tepat tiga subagent sesuai slot awal di atas. Tidak perlu menunggu persetujuan pengguna untuk pekerjaan yang sudah diizinkan.
3. Periksa commit/perubahan, minta reviewer independen, dan jalankan ulang bukti yang relevan hanya setelah source berubah atau bukti sebelumnya belum sah.
4. Gabungkan satu scope pada satu waktu, jalankan gate yang sesuai, dan perbarui laporan di setiap checkpoint.
