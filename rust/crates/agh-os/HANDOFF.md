# Handoff agh-os (branch `s1-os`, worktree `.worktrees/s1-os`)

Aturan: `rust/AGENTS.md`. Pause-save sebelum limit.

## Status terakhir yang diamati
- `cargo test -p agh-os` sebelum penambahan op oracle baru (`rdns`, `is_openwrt`, `limited_reader`, `http_log`, `syslog`, random `maybe_write`/`pending_write`):
  - Unit test `src/lib.rs`: **8 lolos** (`http::tests::{json_time_format,json_time_parse}`, `version::tests::{all_lines,bad_commit_time,dependencies_of_this_build,optional_lines}`, `log::format::tests::time`, `log::zone::tests::find`), doc-test: **1 lolos**.
  - `tests/oracle.rs`: **45 kasus tetap dan 57000 kasus acak, seed 1, 0 perbedaan** (untuk ops lama: `errno`, `exec`, `fields`, `lines`, `ps`, `group`, `user`, `match`, `walk`, `json_time`, `json_duration`, `format_time`, `format_duration`, `maybe_write`, `pending_write`, `version`, `arp`, `byte_cache`, `lru_cache`, `log`, `log_go`, `log_lines`, `log_rotate`).
- Run terakhir setelah penambahan op oracle baru (`AGH_FUZZ_SECS=2 cargo test -p agh-os -- --nocapture`):
  - Unit test `src/lib.rs`: **8 lolos**.
  - `tests/oracle.rs`: **MERAH (gagal)** karena dua temuan pada op baru:
    1. **Bug nyata di `src/rdns.rs`**: di Go `internal/rdns/rdns.go` (`Exchange` mengembalikan `(host, ttl, err)` dan `Process` tetap memakai & men-cache `host`/`ttl` meskipun `err != nil`), sedangkan di `src/rdns.rs` `Exchanger::exchange` mengembalikan `Result<(String, Duration), Error>` dan `unwrap_or_else` membuang `host` & `ttl` menjadi `("", Duration::ZERO)` saat error. Juga cek `cache_ttl = 0` pada `rdns` bila clock belum bergeser di Go vs Rust.
    2. **Generator tes `tests/ops/files.rs` (`random_openwrt`)**: `RELEASE_PATHS` mencampur file `"etc/release"` dan direktori `"etc/release/"` sehingga `TempDir::write_tree` memanggil `create_dir_all` sesudah `write` file yang sama (`Os { code: 17, kind: AlreadyExists }`).
  - `limited_reader`, `http_log`, `syslog`, dan random `maybe_write`/`pending_write` belum sempat selesai dievaluasi karena panic `random_openwrt` dan beda `rdns` muncul lebih dulu.
- Belum dikerjakan:
  - Port tes Go: `bytecache`, `filewalker`, `os_internal_test` (`parsePSOutput`), `renameio`, `arpdb` & `golibs/netutil/arp` (Linux), `rdns`, `limitedreader`, `truncwriter` (perilaku via `exec::run_with_peek`/`max_output`), `executil`, plus tes `watcher` dan `syslog` (socket unix sementara).
  - Fuzz 10 menit (`AGH_FUZZ_SECS=600`).
  - Mengisi `rust/KNOWN_BUGS.md`.
  - `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo check -p agh-os --target aarch64-unknown-linux-gnu`.

## Pekerjaan selesai pada sesi ini
1. Perbaikan `src/renameio.rs` (`close_replace`): cek `symlink_metadata` tujuan untuk meniru `os.Rename` Go (`EEXIST` / `file exists` saat tujuan adalah direktori, bukan `EISDIR`).
2. Perbaikan masking path temporary di `tests/ops/mod.rs` (`std::env::temp_dir()`), `tests/ops/files.rs` (`hide_temp_name`), dan `oracle/os/os.go` (`hideTempName`) sehingga 2 kasus `renameio` (`maybe_write dir`, `pending_write dir`) lolos persis.
3. Perbaikan bug yang ditemukan saat fuzzing awal:
   - `src/arpdb.rs`: `Neighbor::parse` menjaga byte mentah non-UTF-8 di error MAC (`NeighborError::Raw` + `Value::ByteStr`) dan `checked_sub(1)` untuk baris `arp` pendek.
   - `src/log/mod.rs` & `tests/ops/log.rs`: `Logger::log_lines` menerima `impl AsRef<[u8]>` dan memancarkan `Value::ByteStr(line)`.
   - `src/version.rs` & `tests/ops/text.rs`: `format_commit_time` mendukung timestamp di luar rentang ±9999 tahun `jiff::Timestamp` (pergeseran siklus Gregorian 400 tahun); generator `version` menormalisasi UTF-8 untuk `&str` `commit_time`.
   - `src/log/format.rs`, `src/log/value.rs`, `tests/ops/log.rs`: `LoggerAttrs::prefix` dan `msg_prefix` disimpan sebagai `Vec<u8>` lewat `Value::append_raw_bytes` supaya `got prefix ... in record for logger with prefix ...` mengutip byte mentah sama persis dengan Go.
4. Verifikasi empiris `bin/agh-go --check-config -c /nonexistent/agh-test-xyz.yaml`: log default Go memang menulis ke **stderr** (bukan stdout meski komentar di `internal/home/log.go` menyebut stdout).
5. Penambahan op oracle di `rust/oracle/os/{os.go,log.go,rdns.go}` dan `rust/crates/agh-os/tests/ops/{mod.rs,files.rs,text.rs,log.rs,rdns.rs}` untuk `is_openwrt`, `limited_reader`, `http_log`, `syslog`, `rdns`, serta generator acak `maybe_write`/`pending_write`.

## Langkah berikutnya
1. Perbaiki `src/rdns.rs` (pertimbangkan `ExchangeResult` / kembalikan `host` & `ttl` bersama `Option<Error>` agar identik dengan `internal/rdns/rdns.go` — cek pemakai lain bila ada) dan `tests/ops/files.rs` (`random_openwrt` hindari bentrok file vs direktori `"etc/release"`/`"etc/release/"`), lalu perbaiki beda apa pun di op baru (`rdns`, `is_openwrt`, `limited_reader`, `http_log`, `syslog`, random `maybe_write`/`pending_write`).
2. Port semua tes Go di daftar (`bytecache`, `filewalker`, `os_internal_test`, `renameio`, `arpdb` & `golibs/netutil/arp`, `rdns`, `limitedreader`, `truncwriter`/truncation di `exec`, `executil`) + tes `watcher` dan `syslog` (unix socket sementara).
3. Jalankan fuzz 10 menit `AGH_FUZZ_SECS=600 cargo test -p agh-os --test oracle -- --nocapture` dan tambahkan temuan ke `tests/cases/os.txt`.
4. Isi `rust/KNOWN_BUGS.md` (lumberjack UTC/local backup parsing, arpdb `err=<nil>` untuk `0.0.0.0`, gcache `Set` mempertahankan kedaluwarsa, log spasi di akhir saat prefix ganda atau kunci terpesan, log default ke stderr).
5. Jalankan `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, dan `cargo check -p agh-os --target aarch64-unknown-linux-gnu`. Commit final & laporan.
