# Panduan untuk setiap agen

Baca `DECISIONS.md`, `GLOSSARY.md`, `MAP.md`, dan HANDOFF crate/oracle-mu dulu. Kode Go di repo ini adalah kebenaran. Ubah hanya crate yang ditugaskan; butuh perubahan di crate lain, laporkan sebagai permintaan. Jangan ubah kode Go produk, `client_v2/`, atau `app-cases/`.

## Lingkungan
- Kerja hanya di worktree yang diberikan. Commit lokal kecil dan sering. Jangan push atau pindah branch. Tanpa baris atribusi di commit.
- Sampai 10 agen berjalan bersamaan. **Setiap** cargo lewat antrean: `sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo ...`. Binary ada di folder slot, bukan `rust/target/`. Jangan benchmark kecuali tugasmu menyuruh.
- Perintah shell diawali `rtk`. CodeGraph sebelum grep (`projectPath` = akar repo utama). Context7 sebelum memakai crate baru.
- Library AdGuard: `$(go env GOMODCACHE)/github.com/!adguard!team/`.
- `TMPDIR` unik di `rust/target` worktree-mu, bersihkan sesudahnya.
- Hanya `127.0.0.1`, port di atas 1024, stub lokal. Tidak ada query ke internet dari kode atau tes. Tanpa data atau password asli.
- Tanpa sudo, install service, atau ubah jaringan mesin. Jangan jalankan binary Go dengan `--update`, `POST /control/update`, `autofix`, atau `set_static_ip`.
- Hentikan hanya proses yang kamu mulai.

## Siklus
1. Baca semua kode Go scope dan tesnya.
2. Oracle Go di `rust/oracle/<nama>/`.
3. Port tes Go ke Rust. Jalankan, pastikan gagal dulu.
4. Tulis port. Bug ditiru, dicatat di laporan untuk `KNOWN_BUGS.md`.
5. Tes diferensial: 0 beda, masukan tetap dan acak (seed tetap).
6. Fuzz diferensial parser minimal 10 menit (`AGH_FUZZ_SECS=600`); temuan menjadi kasus tetap.
7. `cargo fmt --check`, `clippy --workspace --all-targets -- -D warnings`, `cargo test -p <crate>`, `cargo check --target aarch64-unknown-linux-gnu -p <crate>`.
8. Tulis `HANDOFF.md` crate: selesai, belum, belum diuji.
9. Commit lokal. Review dilakukan agen lain sebelum merge.

## Kode
- Tanpa `unsafe` kecuali mutlak, terisolasi, ber-komentar `SAFETY:`.
- Tanpa `unwrap`/`expect` di luar tes kecuali keadaan mustahil dengan alasan. Tanpa `todo!`, stub, nilai palsu, jawaban rekaman. Jangan melemahkan tes.
- Teks error yang terlihat pengguna atau API sama persis dengan Go.
- Byte bukan UTF-8 (aturan filter, nama DNS) memakai `&[u8]`.
- Jalur query: tanpa alokasi tak perlu, tanpa lock saat `await`, tanpa I/O disk.

## Laporan
`PASS`, `ISSUES`, atau `BLOCKED`, paling banyak 15 baris: commit, perintah dan hasilnya, API/trait publik yang dibuat atau dibutuhkan, bug Go yang ditiru, yang belum diuji.
