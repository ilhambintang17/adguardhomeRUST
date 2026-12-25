# Panduan untuk agen penulis

Baca `DECISIONS.md`, `GLOSSARY.md`, dan `MAP.md` dulu. Kode Go di repo ini adalah kebenaran. Jangan ubah kode Go, `client_v2/`, `app-cases/`, atau crate di luar tugasmu. Kalau butuh perubahan di crate lain, tulis di laporan sebagai permintaan.

## Lingkungan
- Kerja hanya di worktree yang diberikan. Commit lokal di branch-nya. Jangan push, merge, atau pindah branch.
- `export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=3`. Jangan jalankan benchmark kecuali tugasmu menyuruh.
- Library AdGuard: `$(go env GOMODCACHE)/github.com/!adguard!team/`. Baca kode struktur dengan CodeGraph (`projectPath` = akar repo utama) atau langsung dari berkasnya.
- Dokumentasi crate: tool Context7. Tambah dependensi hanya dari daftar `workspace.dependencies`; crate baru harus dilaporkan dengan alasannya.
- Perintah lambat dipecah dan dijalankan bersamaan. Skrip uji selesai sekitar satu menit, kecuali fuzz yang diminta lebih lama.
- Hanya `127.0.0.1`, port tinggi, dan stub lokal. Tidak ada query DNS atau HTTP ke internet dari kode atau tes.
- Jangan jalankan binary Go dengan `--update`, `POST /control/update`, `autofix`, atau `set_static_ip`: itu mengubah mesin.

## Siklus
1. Baca semua kode Go scope dan tesnya.
2. Tulis oracle Go di `rust/oracle/<nama>/main.go`: baca JSONL dari stdin, tulis satu JSONL per baris masukan ke stdout, `{"ok": ...}` atau `{"err": "..."}`. Boleh memakai `internal/` dan library.
3. Port tes Go ke Rust. Pastikan gagal dulu.
4. Tulis port. Bug ditiru, lalu dicatat di `KNOWN_BUGS.md`.
5. Tes diferensial Rust di `crates/<crate>/tests/oracle.rs`: membangun oracle dengan `go build`, mengirim masukan tetap dan acak (seed tetap), membandingkan persis. 0 perbedaan.
6. Fuzz diferensial 10 menit untuk parser: tes yang sama dengan `AGH_FUZZ_SECS=600`. Bawaannya beberapa detik. Temuan menjadi kasus tetap di `crates/<crate>/tests/cases/`.
7. `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
8. Commit lokal dengan baris akhir `Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>`.

## Kode
- Tanpa `unsafe` (lint `deny`). Kalau mutlak perlu: modul terisolasi, `// SAFETY:`, dan sebutkan di laporan.
- Tanpa `unwrap`/`expect` di luar tes, kecuali keadaan mustahil dengan `#[expect(clippy::unwrap_used, reason = "...")]`.
- Tanpa `todo!`, stub, nilai palsu, atau jawaban rekaman di kode. Jangan melemahkan tes.
- Error yang terlihat pengguna atau API punya teks yang sama persis dengan Go.
- Teks yang bisa berisi byte bukan UTF-8 (aturan filter, nama DNS) memakai `&[u8]`.
- Jalur query: tanpa alokasi yang tidak perlu, tanpa lock saat `await`, tanpa I/O disk.
- API kecil dan idiomatis. Fungsi Go yang tidak dipakai siapa pun di `internal/`, `dnsproxy`, `urlfilter`, atau `dnscrypt` tidak perlu di-port; sebutkan yang dilewati.
- Komentar singkat dan menjelaskan alasan. Tanpa nama agen atau riwayat perubahan.

## Laporan
`PASS`, `ISSUES`, atau `BLOCKED`, lalu: API publik yang dibuat (nama dan tanda tangan), jumlah kasus oracle dan perbedaannya, hasil fuzz, tes Go yang tidak di-port beserta alasannya, bug Go yang ditiru, hal yang belum diuji, dan commit terakhir. Maksimal 60 baris.
