# Handoff agh-os (branch `s1-os`, worktree `.worktrees/s1-os`)

Aturan: `rust/AGENTS.md`. Crate dan tesnya kompilasi. `s1-base` sudah digabung sampai 2a7adb1a.

## Status (tes terakhir: `cargo test -p agh-os`)
- Unit test: 8 lolos (`http`, `version`, `log::format`, `log::zone`).
- `tests/oracle.rs`: 45 kasus tetap, **2 beda (merah)**. Input acak belum pernah jalan karena berhenti di situ.
- Kasus tetap yang sama dengan Go: `exec`, rotasi log, sebagian besar `renameio`.
- Ditulis, belum pernah dibandingkan dengan Go: `log` (format), `cache`, `arpdb`, `ioutil`, `glob`, `fs::walk_files`, `os` (ps, group, user), `errno`, `http`, `version`.
- Tanpa tes sama sekali: `watcher`, `rdns`, `signal`, `agh`, `log::syslog`, `is_openwrt`, `LimitedReader`.
- Belum dijalankan: `cargo fmt`, clippy sesudah merge, tes workspace, fuzz 10 menit, cek aarch64. `KNOWN_BUGS.md` belum diisi.

## Terakhir dikerjakan: `src/renameio.rs`, memperbaiki 2 beda itu
1. `os.Rename` Go memberi EEXIST (`file exists`) kalau tujuan adalah direktori (Lstat). Rust memberi `is a directory`. Perbaiki di `close_replace`.
2. Go menaruh file sementara di `/tmp` kalau satu device. `TempDir` tes Rust ada di `target/`, jadi beda device. Pakai `std::env::temp_dir()` di `tests/ops/mod.rs`, dan samarkan angka acak sesudah `/.nama` di direktori mana pun (`hide_temp_name` di `tests/ops/files.rs`, `hideTempName` di `oracle/os/os.go`).

## Langkah berikutnya
1. Dua perbaikan di atas, lalu perbaiki beda dari input acak.
2. Port tes Go: bytecache, filewalker, `os_internal_test` (parsePSOutput), renameio, arpdb dan golibs `netutil/arp` (Linux), rdns, limitedreader, truncwriter, executil. Tambah tes `watcher` dan `syslog` (socket sementara).
3. Isi `KNOWN_BUGS.md`, fuzz, fmt, clippy, tes workspace, cek aarch64 (target belum terpasang), commit, laporan akhir.

## Perintah
    export RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=3
    cd .worktrees/s1-os/rust && cargo test -p agh-os --test oracle
    AGH_FUZZ_SECS=600 cargo test -p agh-os --test oracle
    rustup target add aarch64-unknown-linux-gnu --toolchain 1.97 && cargo check -p agh-os --target aarch64-unknown-linux-gnu

## Temuan
- Log default Go ke **stderr**, bukan stdout (`configureLogger` tidak memanggil `SetOutput`). Dari membaca kode, belum dicek dengan binary.
- Sebelum setting dibaca, home memakai `slog.Default()`: `Format::GoDefault` dengan `Timestamps::Seconds`.
- Bug Go untuk `KNOWN_BUGS.md`: lumberjack membaca waktu lokal di nama backup sebagai UTC; `parsing arp cache` mencatat `err=<nil>` untuk IP 0.0.0.0; gcache `Set` pada kunci lama mempertahankan waktu kedaluwarsa; spasi sisa di akhir baris log kalau prefix ganda atau kunci `level/msg/time/source`.
- Tidak bisa sama: baris `Go version` (jadi `Rust version`), `Dependencies`, nomor goroutine (jadi nomor task atau thread), stack trace panic. Go mati karena SIGPIPE, Rust tidak.
- Oracle butuh `CGO_ENABLED=0 -tags=osusergo -ldflags=-checklinkname=0`; sudah diatur di `tests/common/mod.rs` (salinan dari agh-base).
- `default-features = false` tidak bisa ditimpa di crate anggota; permintaan ke koordinator kalau `jiff`/`notify` mau dikecilkan.
