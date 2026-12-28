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
- `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-bbolt --test gob decode_same_as_go -- --exact --nocapture` lolos pada worktree `cd2cfe78`: 600.30s, 14.016.855 random streams, seed `2026122601`, 0 beda.
- Setelah P2 review, `bin/ageddata -out rust/target/bbolt-p2-fixture` dan dari `rust/`: `AGH_STATS_DB=target/bbolt-p2-fixture/stats.db TMPDIR=target/bbolt-p2-tmp RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 cargo test -p agh-bbolt --test gob real_stats_db -- --ignored --nocapture` lulus (1 passed, 0.27s). Output membuktikan direct-open fixture asli (`5 units`) dan empat repage (`4096`, `8192`, `16384`, `65536`; masing-masing 5 units). `go test -count=1 ./rust/oracle/bbolt` lulus (`[no test files]`; oracle dipanggil oleh tes Rust). Fixture dan TMPDIR sementara sudah dibersihkan.
- Go `go test ./rust/oracle/bbolt` lulus sebelum tes ukuran halaman baru (`[no test files]`; baseline oracle berhasil dibangun).
- Tes `reads_go_database_with_128_kib_pages` awalnya RED: oracle Go berhasil membuat dan membaca DB Go dengan page size 131072, sedangkan Rust mengembalikan `invalid database`. Setelah batas ukuran dihapus, tes lulus.
- `reads_go_database_with_minimum_meta_page_size` memakai page size 80 (header 16 byte + payload meta 64 byte) dan membandingkan dump Rust/Go. Tes lulus. Tes `reads_and_writes_go_database_with_17_mib_pages` memakai fixture Go 17825792-byte pages, memastikan Rust membaca nilai Go, menulis nilai baru, lalu Go dan Rust menghasilkan dump sama.
- Setelah perubahan ukuran halaman: `cargo test --manifest-path rust/Cargo.toml -p agh-bbolt --all-targets -- --nocapture` lulus (9 unit, 14 DB, 4 gob; 1 gob fixture ignored). Fuzz default dalam `scripts_same_as_go` dan `decode_same_as_go` mencatat 0 beda selama run pendek ini.
- Setelah perubahan ukuran halaman: `cargo fmt --manifest-path rust/Cargo.toml --all -- --check`, `cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings`, dan `cargo check --manifest-path rust/Cargo.toml --workspace --target aarch64-unknown-linux-gnu` lulus.
- Setelah perubahan parser ukuran halaman: `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test --manifest-path rust/Cargo.toml -p agh-bbolt --test db scripts_same_as_go -- --exact --nocapture` lulus pada 602.46 detik: `510 files, 1075917 script lines, seed 2026122601, 0 differences`.
- Verifikasi koordinator pada HEAD setelah perubahan page size: `cargo test --offline --manifest-path rust/Cargo.toml -p agh-bbolt --all-targets` lulus (9 unit, 14 DB, 4 gob, 1 ignored). `cargo fmt --manifest-path rust/Cargo.toml --all -- --check`, `cargo clippy --offline --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings`, dan `cargo check --offline --manifest-path rust/Cargo.toml --workspace --target aarch64-unknown-linux-gnu` lulus. Fuzz koordinator seed `2026122601` lulus 601.29 detik: `473 files, 998709 script lines, 0 differences`.
- Fuzz gob 600 detik yang dicatat di atas berasal dari checkpoint sebelumnya.
  Koordinator memulai `cargo test --workspace` setelah perubahan ukuran halaman,
  lalu menghentikannya saat pengguna meminta stop; tidak ada exit code akhir
  yang tercatat. Cuplikan output menunjukkan tes unit bbolt 9/9, DB 14/14,
  serta sebagian tes gob berhasil, tetapi jangan klaim workspace PASS.
- Sparse overflow regression `sparse_go_overflow_opens_under_a_bounded_address_space`
  now exercises the Go oracle's 512 MiB sparse file with an empty root leaf
  spanning 131,073 pages. Before the Rust fix, the test reached the child only
  after the Go oracle returned `empty root`; the child aborted trying to
  allocate 536,875,008 bytes under its 256 MiB virtual-memory limit. The Rust
  reader now checks the logical page span separately and reads only the
  descriptor table and bytes required by the leaf/branch entries. Freelist
  loading reads the encoded IDs only, and commit uses the page-span count
  without reading the full span. The test passes after the fix. No arbitrary
  page-size or overflow-span cap was added. Keep
  `reads_and_writes_go_database_with_17_mib_pages` unchanged; it passes with
  this reader.
- Audit upstream: `go test ./internal/common ./internal/freelist` dari modul cache `go.etcd.io/bbolt@v1.5.1` — 68 passed di 2 package.
- Tes `internal/stats/unit_internal_test.go` menguji logika `stats` (scope 9) dan `sessionstorage_test.go` logika `aghuser` (scope 4), jadi belum di-port di sini.

## Belum diuji / batasan

- Angka ditulis dan dibaca little-endian. Target hanya x86_64 dan aarch64; di mesin big-endian berkas Go tidak akan terbaca.

- Mati listrik sungguhan (urutan `fsync` diuji hanya lewat proses yang dibunuh dan meta page yang dirusak).
- Ukuran halaman lain selain 80 byte, 4 KiB, 8 KiB, 16 KiB, 64 KiB, 128 KiB, dan 17 MiB belum diuji; aarch64 hanya `cargo check`.
- Nilai gob yang dilewati dibatasi 500 tingkat (Go lebih dalam).
- Bucket bersarang bisa dibaca dan dihapus, tidak bisa diubah.

## Audit padanan tes upstream bbolt v1.5.1

Audit dilakukan terhadap `internal/common/page_test.go` dan seluruh tes di `internal/freelist/{array,hashmap,freelist}_test.go`.

| Tes Go | Padanan Rust / alasan pengecualian |
|---|---|
| `TestPage_typ`, `TestPage_dump` | Helper debug internal Go; Rust tidak mengekspos formatter/hexdump halaman. Tidak memengaruhi format berkas atau API AdGuard. |
| `TestPgids_merge`, `TestPgids_merge_quick` | Rust memakai `BTreeSet<u64>` untuk himpunan halaman, bukan slice `Pgids`; urutan halaman yang dibaca/ditulis dan kesetaraan Go↔Rust diuji lewat `scripts_same_as_go`, `reads_and_rewrites_go_files`, serta tes alokasi tambahan. |
| `TestFreelistArray_allocate`, `TestFreelistHashmap_allocate`, `TestFreelistHashmap_mergeWithExist`, `TestFreelistHashmap_GetFreePageIDs` | Dua backend Go adalah detail implementasi; Rust hanya punya allocator `BTreeSet`. Padanan: `allocation_uses_first_contiguous_free_run_then_appends`, `committed_pending_pages_join_adjacent_free_pages`, plus urutan set/file yang diuji oleh oracle. |
| `TestInvalidArrayAllocation`, `TestFreelistHashmap_init_panics` | Internal Go menolak input backend tertentu. Rust menerima satu set terurut otomatis; saat membaca file, `read_freelist` menolak ID reserved 0/1, duplikat, out-of-range, dan page-list sendiri (`freelist_rejects_reserved_duplicate_out_of_range_and_self_pages`). |
| `Test_Freelist_Array_Rollback`, `Test_Freelist_Hashmap_Rollback` | Kedua backend Go memiliki state pending/alloc internal berbeda. Rust menggunakan transaksi eksklusif, dan kesetaraan rollback diperiksa lewat `scripts_same_as_go`. |
| `TestFreelist_free`, `TestFreelist_free_overflow`, `TestFreelist_free_double_free_panics`, `TestFreelist_free_meta_panics`, `TestFreelist_free_freelist`, `TestFreelist_free_freelist_alloctx` | Padanan range, overflow, reuse, dan duplikasi diuji oleh tes `Pages` serta fuzz file Go↔Rust. Parser freelist menolak halaman reserved/duplikat; tidak ada API publik `Free(Page)` yang menerima objek halaman. |
| `TestFreelist_release`, `TestFreelist_releaseRange`, `TestFreelist_E2E_Rollbacks`, `TestFreelist_E2E_RollbackPanics` | Rust tidak menyimpan antrean pending multi-txid untuk pembaca. Satu transaksi eksklusif memakai set `pending`; drop berarti rollback. Ini diliput `scripts_same_as_go`, tes fault, dan tes BTreeSet release. |
| `TestFreeList_init`, `TestFreeList_reload`, `TestTxidSorting` | Init/reopen diuji melalui buka DB, kehilangan freelist, dan crash/fault. Urutan txid pending tidak berlaku pada desain satu transaksi eksklusif; guard max txid diuji eksplisit. |
| `TestFreelist_read`, `TestFreelist_read_panics`, `TestFreelist_write`, `TestFreelist_E2E_HappyPath`, `TestFreelist_E2E_MultiSpanOverflows`, `TestFreelist_E2E_Reload`, `TestFreelist_E2E_SerDe_HappyPath`, `TestFreelist_E2E_SerDe_AcrossImplementations`, `Test_freelist_ReadIDs_and_getFreePageIDs` | Format baca/tulis lintas implementasi diuji oleh `scripts_same_as_go` dan `reads_and_rewrites_go_files`; tes terakhir menghasilkan 70.000 halaman bebas (melewati ambang `0xFFFF`) lalu Go membaca/check hasil Rust. `real_stats_db` menguji database stats pada empat ukuran halaman. |

Tes dua allocator spesifik Go tidak diterapkan satu per satu karena Rust sengaja memakai satu struktur data berbeda. Padanan yang terlihat dari luar diuji melalui DB file dan hasil operasi yang sama; tes langsung allocator/parser baru lulus. Review independen tetap wajib sebelum merge.

## Sparse overflow follow-up

- The initial WIP test did not compile because its child called `db.begin()` on
  an immutable binding. Changed it to mutable before the RED run; this was a
  test compile fix, not a production change.
- RED command (the test compiled after fixing its mutable binding):

  ```sh
  rtk proxy env RUSTUP_TOOLCHAIN=1.97 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s-bbolt/rust/target/bbolt-sparse-tmp GOCACHE=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s-bbolt/rust/target/bbolt-sparse-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh env CARGO_BUILD_JOBS=2 cargo test --manifest-path rust/Cargo.toml -p agh-bbolt --test db sparse_go_overflow_opens_under_a_bounded_address_space -- --exact --nocapture
  ```

  The Go oracle returned `empty root`; the Rust child then aborted with
  `memory allocation of 536875008 bytes failed` (SIGABRT), so the test failed
  for the expected production behavior.
- After the prefix-read fix, the same exact test passed (outer test plus bounded
  child; 0.35 s). `cargo test --manifest-path rust/Cargo.toml -p agh-bbolt
  --all-targets -- --nocapture` passed: 9 unit, 15 DB, 4 gob, 1 ignored;
  DB tests include the sparse case and 17 MiB page read/write; short DB fuzz
  reported 3 files, 2,821 script lines, 0 differences, and gob reported 69,132
  random streams, 0 differences.
- These checks passed on the modified source:

  ```sh
  rtk proxy env RUSTUP_TOOLCHAIN=1.97 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh env CARGO_BUILD_JOBS=2 cargo fmt --manifest-path rust/Cargo.toml -p agh-bbolt -- --check
  rtk proxy env RUSTUP_TOOLCHAIN=1.97 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh env CARGO_BUILD_JOBS=2 cargo clippy --manifest-path rust/Cargo.toml -p agh-bbolt --all-targets -- -D warnings
  rtk proxy env RUSTUP_TOOLCHAIN=1.97 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh env CARGO_BUILD_JOBS=2 cargo check --manifest-path rust/Cargo.toml -p agh-bbolt --target aarch64-unknown-linux-gnu
  ```
- A new 600-second bbolt file-script fuzz and independent re-review are still
  pending. Coordinator requested serialization while the DHCP 600-second fuzz
  is running. Do not merge or call the scope complete until those are done.

## Sparse far-offset entry follow-up (2026-12-28)

- Added a second sparse fixture with a 512 MiB root overflow span, a one-byte
  bucket name at byte 256 MiB, and a one-byte child key/value. The Go oracle
  opens the file and reads `b/k = v`; `go test -count=1 ./rust/oracle/bbolt`
  passes. This leaves the original empty-root test unchanged.
- RED on `f318a3ec`: the bounded child failed while opening the same Go-readable
  fixture with `memory allocation of 268435473 bytes failed` (SIGABRT); the
  parent regression failed on the child status.
- The reader now loads the bounded descriptor table and reads each key/value
  range independently. It does not materialize gaps and adds no page-size or
  overflow-span cap. The same bounded test is GREEN (parent and child pass;
  0.34 s).
- After the fix, `cargo test --offline -p agh-bbolt --all-targets --
  --nocapture` passes: 9 unit, 16 DB, 4 gob, 1 ignored. Short file-script
  fuzz: 2 files/2,289 lines/0 differences; gob: 72,447 streams/0 differences.
- Package `cargo fmt -- --check`, clippy `--all-targets -- -D warnings`, and
  `cargo check --all-targets --target aarch64-unknown-linux-gnu` all pass.
- The post-fix file-script fuzz for this and the following parser change is
  recorded below. Independent review of the combined fixes is still pending.

## Overlapping descriptor range follow-up (2026-12-28)

- Added a Go-readable root leaf with two bucket entries. Their key/value ranges
  overlap, each endpoint remains within the 4096-byte page, and the cumulative
  key/value length is 6002 bytes. Go reads `b/k = v` and `c/k = w` from the
  fixture; `go test -count=1 ./rust/oracle/bbolt` passes.
- RED on `8a04fb33`: the focused Rust test reaches `tx.get` and returns
  `Corrupt("element out of its page")`. The failure came only from the
  cumulative-length check; Go's `LeafPageElement.Key` and `Value` use each
  descriptor's slice independently.
- Removed the cumulative byte-count rejection while retaining checked addition
  and the per-range `end <= span_len` check. The exact test is GREEN.
- `cargo test --offline --manifest-path rust/Cargo.toml -p agh-bbolt
  --all-targets -- --nocapture`: 9 unit, 17 DB, 4 gob passed; 1 gob fixture
  ignored. Short file-script fuzz: 3 files/2821 lines/0 differences; gob:
  73171 streams/0 differences.
- Post-fix file-script fuzz PASS: seed `2026122601`, 474 files, 1002269
  script lines, 0 differences, 601.23 s.
- Package fmt check, Clippy `--all-targets -- -D warnings`, and aarch64 package
  check pass. Independent review of this fix remains pending.

Exact commands for the new regression and long fuzz:

```sh
rtk proxy env GOCACHE=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s-bbolt/rust/target/bbolt-overlap-gocache TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s-bbolt/rust/target/bbolt-overlap-tmp go test -count=1 ./rust/oracle/bbolt
rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s-bbolt/rust/target/bbolt-overlap-tmp GOCACHE=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s-bbolt/rust/target/bbolt-overlap-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline --manifest-path rust/Cargo.toml -p agh-bbolt --test db reads_go_leaf_with_overlapping_entry_ranges -- --exact --nocapture
rtk proxy env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s-bbolt/rust/target/bbolt-overlap-fuzz-tmp GOCACHE=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s-bbolt/rust/target/bbolt-overlap-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline --manifest-path rust/Cargo.toml -p agh-bbolt --test db scripts_same_as_go -- --exact --nocapture
```

## Overlapping-range allocation amplification follow-up (2026-12-28)

- Added a Go fixture with 65,535 leaf descriptors all pointing at the same
  1 MiB key/value bytes. The live bbolt oracle opens the file, reads the first
  key and value, and verifies the value length and endpoints.
- Go oracle baseline: `GOCACHE=rust/target/bbolt-ampl-gocache go test -count=1
  ./rust/oracle/bbolt` passes.
- Rust RED on `c55f730e`: the exact bounded-child regression aborted under a
  256 MiB address-space limit with `memory allocation of 1048576 bytes failed`
  and SIGABRT while opening the Go-readable fixture.
- The parser now validates every descriptor range, coalesces overlapping and
  adjacent file ranges, reads each union once, and stores entry key/value as
  checked `Arc<[u8]>` slices. Public results are copied only when returned.
  No format cap or cumulative-range rejection was added.
- Exact regression is GREEN: `repeated_large_overlap_opens_under_a_bounded_address_space`
  (outer test and limited child pass).
- The limited child now opens the Go fixture's named bucket and calls
  `tx.get(b"b", b"k")`; it asserts the returned value is exactly 1 MiB and
  checks both endpoint bytes are `x`. The Go fixture likewise reads the key
  and verifies the value length and endpoints before returning the oracle case.
- Go oracle verification after this test change: `GOCACHE=/tmp/agh-bbolt-overlap-review-gocache
  go test -count=1 ./rust/oracle/bbolt` passes (3 tests). The exact bounded
  Rust test passes in 0.44 s, including its 256 MiB child.
- After the fix, package `--all-targets` passes: 9 unit, 18 DB, 4 gob passed;
  1 gob fixture ignored. DB script smoke fuzz: 3 files/2,821 lines/0
  differences; gob: 71,706 random streams/0 differences.
- `cargo fmt --all -- --check`, Clippy `-p agh-bbolt --all-targets -- -D
  warnings`, and `cargo check -p agh-bbolt --target aarch64-unknown-linux-gnu`
  pass on this source.
- Post-final-change file-script fuzz PASS: seed `2026122601`, 569 files,
  1,208,067 script lines, 0 differences, 602.07 s. Independent review and the
  coordinator's rerun of this evidence remain pending.

Commands for the new fixture and checks:

```sh
GOCACHE=/tmp/agh-bbolt-overlap-review-gocache rtk go test -count=1 ./rust/oracle/bbolt
GOCACHE=/tmp/agh-bbolt-overlap-review-gocache TMPDIR=/tmp/agh-bbolt-ampl-validation-tmp RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline --manifest-path rust/Cargo.toml -p agh-bbolt --test db repeated_large_overlap_opens_under_a_bounded_address_space -- --exact --nocapture
GOCACHE=/tmp/agh-bbolt-overlap-review-gocache TMPDIR=/tmp/agh-bbolt-ampl-validation-tmp RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline --manifest-path rust/Cargo.toml -p agh-bbolt --all-targets -- --nocapture
RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo fmt --manifest-path rust/Cargo.toml -p agh-bbolt -- --check
RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo clippy --offline --manifest-path rust/Cargo.toml -p agh-bbolt --all-targets -- -D warnings
RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo check --offline --manifest-path rust/Cargo.toml -p agh-bbolt --target aarch64-unknown-linux-gnu
GOCACHE=/tmp/agh-bbolt-overlap-review-gocache TMPDIR=/tmp/agh-bbolt-ampl-validation-tmp AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline --manifest-path rust/Cargo.toml -p agh-bbolt --test db scripts_same_as_go -- --exact --nocapture
```

## On-demand value read follow-up (2026-12-28)

- Added a Go-readable sparse database whose root leaf contains bucket `b` and
  an unrelated 512 MiB value under key `z`. The Go oracle opens it and reads
  `b/k = v` without touching the sparse value range.
- `go test -count=1 ./rust/oracle/bbolt` passes after adding the fixture and
  `sparse_unrelated_large_value_lookup_uses_bounded_memory` Rust regression.
  The Rust regression runs in a child with a 256 MiB address-space limit and
  checks bucket listing and `get(b, k)`.
- Test-first evidence on `59b86762`: the Rust child aborted while allocating
  `536870930` bytes (SIGABRT); the parent test failed on child status. The Go
  oracle passed. This reproduced the unrelated-value allocation without
  weakening the test.
- `find_page` now binary-searches by reading only the key ranges Go's cursor
  compares, then reads the selected key/value ranges. Checked addition and
  logical page-span bounds remain in place for every range it reads. It does
  not reject values by size; any selected value whose descriptor fits its
  Go-readable page span remains supported. `walk_bucket_names` reads bucket
  names without materializing ordinary values and records every page in each
  overflow span so duplicate/overlapping page use remains an error.
- Corrupt descriptors extending beyond their logical page span are rejected
  by Rust as `Corrupt`. bbolt v1.5.1's `UnsafeByteSlice` does not itself check
  page bounds and can address adjacent mapped bytes for malformed files; that
  unsafe malformed-file behavior is not treated as a stable Go parity case.
  The differential fixture remains a valid Go-readable database with all
  ranges inside the declared root span.
- Focused Rust GREEN after the source fix: exact
  `sparse_unrelated_large_value_lookup_uses_bounded_memory` passes in 0.34 s,
  including its 256 MiB child. Go oracle `go test -count=1
  ./rust/oracle/bbolt` passes (4 tests). Package gates after the final source
  change: `cargo clippy -p agh-bbolt --all-targets -- -D warnings` passes;
  `cargo test -p agh-bbolt --all-targets -- --nocapture` passes (9 unit, 19
  DB, 4 gob; 1 ignored); `cargo fmt -p agh-bbolt -- --check` passes after
  formatting; `cargo check -p agh-bbolt --target aarch64-unknown-linux-gnu`
  passes. All were run through `rust/tools/slot.sh` with toolchain 1.97 and
  two build jobs.
- Post-fix file-script fuzz on source commit `629cd9d1`: 601.83 s, seed
  `2026122601`, 453 files, 959301 script lines, 0 differences. Exact command:

  ```sh
  RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 GOCACHE="$PWD/rust/target/bbolt-lazy-gocache" TMPDIR="$PWD/rust/target/bbolt-lazy-fuzz-tmp" AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 rtk sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline --manifest-path rust/Cargo.toml -p agh-bbolt --test db scripts_same_as_go -- --exact --nocapture
  ```

## NO_FREELIST sparse unrelated-value regression (2026-12-28)

- Added a Go-readable 512 MiB sparse unrelated-value fixture whose meta page
  stores `NO_FREELIST`, plus a Go oracle test and a Rust bounded-child test.
- Go oracle verified with
  `GOCACHE="$PWD/rust/target/bbolt-nofreelist-gocache" go test -count=1
  ./rust/oracle/bbolt`: PASS (`ok`, 0.008 s after the source fix).
- Test-first RED on the prior source: the child aborted at the 256 MiB limit
  trying to allocate 536,870,930 bytes; the exact outer test failed on child
  SIGABRT. Before the source change, the first attempt lacked the worktree-local
  GOCACHE and failed to build its Go oracle; the recorded RED is the rerun with
  the local cache.
- `walk_pages` now reads the page descriptor table directly. It checks every
  branch key and leaf key/value range against the logical page span without
  reading those contents. It follows branch child IDs and reads only
  bucket-entry values needed to recurse; ordinary values are not materialized
  while rebuilding the freelist.
- The exact Rust bounded-child test passes after the change (outer and child
  each 1/1). `cargo test -p agh-bbolt --all-targets -- --nocapture` passes (9
  unit, 20 DB, 4 gob; 1 ignored). `cargo fmt -p agh-bbolt -- --check`, Clippy
  `-D warnings`, and `cargo check -p agh-bbolt --target
  aarch64-unknown-linux-gnu` pass. These Rust commands ran through the
  root-worktree `rust/tools/slot.sh` with toolchain 1.97 and two build jobs;
  `.worktrees/s-bbolt` predates `rust/tools/slot.sh`.
- The 601.15-second fuzz result above was run before the final all-descriptor
  range-validation change and does not cover the current source. Fresh
  post-validation differential fuzz PASS: 600.65 s, seed `2026122601`, 525
  files, 1,112,148 script lines, 0 differences. Exact command:

  ```sh
  GOCACHE="$PWD/rust/target/bbolt-nofreelist-gocache" TMPDIR="$PWD/rust/target/bbolt-nofreelist-tmp" AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline --manifest-path rust/Cargo.toml -p agh-bbolt --test db scripts_same_as_go -- --exact --nocapture
  ```

## NO_FREELIST bucket-value header regression (2026-12-28)

- Added a Go-readable sparse database with `NO_FREELIST` and a bucket-flagged
  root entry `z` whose 512 MiB sparse value begins with a valid 16-byte
  non-inline bucket header. The Go oracle opens the file and reads `b/k = v`.
- `go test -count=1 ./rust/oracle/bbolt` passes after adding the fixture.
- Rust regression:
  `sparse_bucket_value_no_freelist_opens_under_a_bounded_address_space`
  opens the fixture in a 256 MiB child, checks bucket names `b,z`, and reads
  `b/k = v`. Test-first RED on `4144539c` aborted while allocating 536,870,912
  bytes; the outer test exited 101. The Go oracle passed first.
- `walk_pages` now reads only the 16-byte header for non-inline bucket values.
  For inline buckets it reads the inline page header and descriptor table,
  validates every key/value range against both inline and page spans, and
  reads only nested bucket headers needed for page traversal. Ordinary values
  remain unread during freelist rebuild.
- Exact bounded-child GREEN passes (outer and 256 MiB child). Package
  `--all-targets` passes (9 unit, 21 DB, 4 gob; 1 ignored), fmt check passes,
  Clippy `-D warnings` passes, and the package AArch64 check passes. All Rust
  commands used `rust/tools/slot.sh`, toolchain 1.97, and two build jobs.
- Fresh post-fix file-script differential fuzz on source commit `fab1f33a`
  passes: 609.43 s, seed `2026122601`, 503 files, 1,061,441 script lines,
  0 differences/errors. Exact command:

  ```sh
  rtk env AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s-bbolt/rust/target/bbolt-bucket-p2-tmp GOCACHE=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s-bbolt/rust/target/bbolt-bucket-p2-gocache sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test --offline --manifest-path rust/Cargo.toml -p agh-bbolt --test db scripts_same_as_go -- --exact --nocapture
  ```
