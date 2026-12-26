# agh-bbolt

Format berkas `go.etcd.io/bbolt` v1.5.1 dan nilai gob `unitDB` dari `stats.db`. Tanpa dependensi, tanpa `unsafe`.

## API

- `Db::open(path, mode, timeout: Option<Duration>)`: `None` menunggu kunci selamanya (seperti `stats`), `sessions.db` memakai 1 detik.
- `Db::begin() -> Tx`; tanpa `commit`, drop berarti rollback. Satu penulis: `begin` butuh `&mut`, jadi pemakai membungkusnya dengan `Mutex`.
- `Tx`: `buckets`, `entries`, `get`, `put`, `delete`, `create_bucket_if_not_exists`, `delete_bucket`, `commit`.
- `UnitDb::encode` / `UnitDb::decode`, `CountPair`. Nama memakai `Vec<u8>`.
- `Error`: teks sama dengan `bbolt/errors`. `Corrupt` untuk berkas yang membuat Go panic.

## Commit yang gagal

- Gagal menulis atau sync halaman data: state tidak berubah, transaksi berikutnya boleh jalan.
- Gagal menulis atau sync meta: meta dan freelist dibaca ulang dari berkas (seperti rollback Go). Commit berikutnya menulis ulang dan sync meta itu dulu; selama gagal, tidak ada halaman data yang ditulis. Kalau pembacaan ulang gagal, commit ditolak sampai berkas dibuka lagi.
- Jika ID transaksi sudah mencapai `u64::MAX - 1`, commit berikutnya ditolak sebelum menulis. ID yang terakhir ditulis tetap bisa dibuka kembali.

## Untuk scope berikutnya

- Scope 9 (`stats`): `get` pada bucket yang tidak ada memberi `BucketNotFound` (Go: bucket `nil`). Go `deleteOldUnits` menghapus sambil `ForEach` dan tetap mengunjungi semua bucket: kumpulkan `buckets()` dulu, lalu hapus. Urutan pasangan saat hitungannya sama mengikuti map Go (acak). Pesan `gob decode` hanya masuk log, dan teksnya tidak sama persis.
- Scope 4 (`aghuser`): format nilai sesi (4 byte expire, 2 byte panjang, login) belum di-port; itu logika `aghuser`, bukan format berkas. `ForEach` = `entries`.

## Bukti

- `cargo test -p agh-bbolt` pada `aa89592f` lolos 19 tes. Cakupan mencakup skrip acak Go/Rust, `tx.Check()` Go pada tulisan Rust, proses dibunuh saat menulis (40 kali), meta page robek, berkas tanpa freelist, freelist lebih dari 0xFFFF halaman, bucket bersarang, berkas rusak, dan gob dua arah.
- `src/faults.rs`: setiap write dan sync dalam commit digagalkan (juga dua commit berturut-turut) lalu diperiksa `tx.Check()` Go, urutan data, sync, meta, sync, dan branch selalu beranak dua atau lebih.
- `cargo test -p agh-bbolt --lib exhausted_transaction_id_leaves_the_database_readable` awalnya gagal karena commit menulis ID yang tidak dapat dibaca ulang. Setelah guard ditambahkan, tes lolos dan memastikan penolakan tidak menulis ke disk.
- `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-bbolt --test db scripts_same_as_go -- --exact --nocapture` lolos pada kode akhir (`dad33293` / `2734430f`): `567 files, 1203595 script lines, seed 2026122601, 0 differences` (`602.19s`).
- `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-bbolt --test gob decode_same_as_go -- --exact --nocapture` dihentikan saat pengguna meminta stop di ~3m56s. Masih perlu diselesaikan 600s penuh, verifikasi ulang `real_stats_db` (`bin/ageddata`), audit kesetaraan tes `go.etcd.io/bbolt@v1.5.1` (`internal/common`, `internal/freelist`), gate workspace + `aarch64`, dan review independen (`rust-reviewer` berbeda dari penulis). `damaged_files_do_not_panic` menguji ketahanan parser.
- `AGH_STATS_DB=<path absolut>/stats.db cargo test -p agh-bbolt --test gob real_stats_db -- --ignored --nocapture` pada `2734430f` lolos dengan 5 unit dari `bin/ageddata` pada masing-masing ukuran halaman 4096, 8192, 16384, dan 65536 byte. Fixture disalin oleh Go ke berkas baru memakai `bbolt.Options.PageSize`, lalu ditulis ulang Rust dan diperiksa Go.
- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, dan `cargo check --workspace --target aarch64-unknown-linux-gnu` pada `2734430f` lolos untuk worktree `s-bbolt`.
- Tes `internal/stats/unit_internal_test.go` menguji logika `stats` (scope 9) dan `sessionstorage_test.go` logika `aghuser` (scope 4), jadi belum di-port di sini.

## Belum diuji / batasan

- Angka ditulis dan dibaca little-endian. Target hanya x86_64 dan aarch64; di mesin big-endian berkas Go tidak akan terbaca.

- Mati listrik sungguhan (urutan `fsync` diuji hanya lewat proses yang dibunuh dan meta page yang dirusak).
- Ukuran halaman selain empat ukuran yang diuji, aarch64 hanya `cargo check`.
- Nilai gob yang dilewati dibatasi 500 tingkat (Go lebih dalam).
- Bucket bersarang bisa dibaca dan dihapus, tidak bisa diubah.
