# agh-bbolt

Format berkas `go.etcd.io/bbolt` v1.5.1 dan nilai gob `unitDB` dari `stats.db`. Tanpa dependensi, tanpa `unsafe`.

## API

- `Db::open(path, mode, timeout: Option<Duration>)`: `None` menunggu kunci selamanya (seperti `stats`), `sessions.db` memakai 1 detik.
- `Db::begin() -> Tx`; tanpa `commit`, drop berarti rollback. Satu penulis: `begin` butuh `&mut`, jadi pemakai membungkusnya dengan `Mutex`.
- `Tx`: `buckets`, `entries`, `get`, `put`, `delete`, `create_bucket_if_not_exists`, `delete_bucket`, `commit`.
- `UnitDb::encode` / `UnitDb::decode`, `CountPair`. Nama memakai `Vec<u8>`.
- `Error`: teks sama dengan `bbolt/errors`. `Corrupt` untuk berkas yang membuat Go panic.

## Untuk scope berikutnya

- Scope 9 (`stats`): `get` pada bucket yang tidak ada memberi `BucketNotFound` (Go: bucket `nil`). Go `deleteOldUnits` menghapus sambil `ForEach` dan tetap mengunjungi semua bucket: kumpulkan `buckets()` dulu, lalu hapus. Urutan pasangan saat hitungannya sama mengikuti map Go (acak). Pesan `gob decode` hanya masuk log, dan teksnya tidak sama persis.
- Scope 4 (`aghuser`): format nilai sesi (4 byte expire, 2 byte panjang, login) belum di-port; itu logika `aghuser`, bukan format berkas. `ForEach` = `entries`.

## Bukti

- `cargo test -p agh-bbolt`: skrip acak di Go dan Rust (juga bergantian pada satu berkas), `tx.Check()` Go pada tulisan Rust, proses dibunuh saat menulis (40 kali), meta page robek, berkas tanpa freelist, freelist lebih dari 0xFFFF halaman, bucket bersarang, berkas rusak, gob dua arah dan aliran yang dimutasi.
- `AGH_FUZZ_SECS=600` untuk `scripts_same`, `damaged_files`, `decode_same`.
- `stats.db` dari `bin/ageddata`: `AGH_STATS_DB=<berkas> cargo test -p agh-bbolt --test gob real_stats -- --ignored`.
- Tes `internal/stats/unit_internal_test.go` menguji logika `stats` (scope 9) dan `sessionstorage_test.go` logika `aghuser` (scope 4), jadi belum di-port di sini.

## Belum diuji / batasan

- Mati listrik sungguhan (urutan `fsync` diuji hanya lewat proses yang dibunuh dan meta page yang dirusak).
- Ukuran halaman selain 4096 (dibaca dari berkas, 128 sampai 65536), aarch64 hanya `cargo check`.
- Nilai gob yang dilewati dibatasi 500 tingkat (Go lebih dalam).
- Bucket bersarang bisa dibaca dan dihapus, tidak bisa diubah.
