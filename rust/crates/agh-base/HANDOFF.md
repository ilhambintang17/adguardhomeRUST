# agh-base: serah terima

Branch `s1-base`, worktree `.worktrees/s1-base`. Aturan kerja: `rust/AGENTS.md`.

## Selesai (tes unit dan oracle lolos)
- `bytestring`, `error`, `quote`, `strconv`, `duration`, `lower`, `netip`, `idna` (commit 90149321).
- `netutil` dengan `mac`, `reversed`, `subnet` (commit 2a7adb1a).
- `url`: selesai diperbaiki (`validate_http_url` kini memakai `lower::equal_fold`), oracle Go (`oracle/base/url.go`, `tests/ops/url.rs`) terhubung dan lolos (1.173.000 kasus acak 15 detik, 0 perbedaan, termasuk konstruksi `Url` langsung dan `to_bytes`), serta 6 tes unit port Go stdlib & `urlutil` lolos.
- `tables.rs` dibuat oleh `rust/oracle/base/gentables`, jangan diedit dengan tangan.

## Ditulis dan lolos tes unit port Go, BELUM dihubungkan ke `tests/ops/` (oracle belum diuji ke Rust)
- `src/mathutil.rs` (`bool_to_number`, `Number`) — oracle Go `oracle/base/mathutil.go` sudah ditulis, `tests/ops/` belum dibuat.
- `src/stringutil.rs` (`clone_slice_or_empty`, `contains_fold`, `filter_out`, `trim_space`, `trim_space_bytes`, `split_trimmed`, `split_trimmed_bytes`, `write_to_builder`) — oracle Go `oracle/base/stringutil.go` sudah ditulis, `tests/ops/` belum dibuat.
- `src/validate.rs` (`Validate`, `Ordered`, `Zero`, `append`, `append_slice`, `slice`, `equal`, `in_range`, `no_greater_than`, `no_less_than`, `not_empty`, `not_empty_slice`, `not_negative`, `not_nil`, `positive`) — oracle Go `oracle/base/validate.go` sudah ditulis, `tests/ops/` belum dibuat.
- `src/container.rs` (`KeyValue`, `KeyValues`, `MapSet`, `map_set_to_string`, `SortedSliceSet`, `RingBuffer`) — oracle Go `oracle/base/container.go` sudah ditulis, `tests/ops/` belum dibuat.
- `src/hostsfile.rs` (`ERR_EMPTY_LINE`, `ERR_NO_HOSTS`, `MAX_SCAN_TOKEN_SIZE`, `LineError`, `Record`, `Set`, `DiscardSet`, `FuncSet`, `parse`, `parse_named`, `Storage`, `DefaultStorage`, `default_hosts_paths`) — oracle Go `oracle/base/hostsfile.go` sudah ditulis, `tests/ops/` belum dibuat.

## Belum dikerjakan
1. Buat `tests/ops/` untuk `mathutil`, `stringutil`, `validate`, `container`, dan `hostsfile`, lalu hubungkan ke `tests/ops/mod.rs` (sisi Go di `rust/oracle/base/{mathutil,stringutil,validate,container,hostsfile}.go` sudah ada dan terkompilasi lewat `go build`).
2. Perbarui `rust/KNOWN_BUGS.md` (tambahkan `stringutil.ContainsFold` yang melewatkan K/S lipatan ketiga DAN memotong `s[:len(substr)]` menurut panjang byte `substr`, serta perilaku `hostsfile.DefaultStorage.Add` yang membuat entri peta kosong).
3. Jalankan fuzz diferensial 10 menit penuh:
   `AGH_FUZZ_SECS=600 cargo test -p agh-base --test oracle same_as_go -- --nocapture`
   dan simpan kasus tepi baru ke `tests/cases/base.txt`.
4. Jalankan verifikasi penuh: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, dan `cargo check -p agh-base --target aarch64-unknown-linux-gnu`.

## Temuan
- `stringutil.ContainsFold` di Go bukan hanya memakai `unicode.SimpleFold` sekali untuk rune awal (`'k'` -> `'\u{212a}'` melewatkan `'K'`), tetapi juga membandingkan `s[:len(substr)]` (panjang byte `substr`), sehingga `ContainsFold("x\u{212a}x", "k")` bernilai `false` di Go (`\u{212a}` terpotong menjadi 1 byte `\xe2`). Implementasi Rust mengikuti persis perilaku ini.
- `hostsfile.Record.UnmarshalText` di Go gagal pada hostname dengan byte non-UTF-8 (`idna.ToASCII` menolak byte invalid).
- `go build ./rust/oracle/base` sudah diverifikasi lolos termasuk file oracle baru (`url.go`, `mathutil.go`, `stringutil.go`, `validate.go`, `container.go`, `hostsfile.go`).
- Simbol Go yang sengaja dilewati karena tidak dipakai di `internal/` (non-`next`), `dnsproxy`, `urlfilter`, atau `dnscrypt`:
  - `net/url` & `urlutil`: `JoinPath`, `Values.Clone`, `Url::clone`, `ValidateFileURL`, `ValidateGRPCURL`, `IsValidGRPCURLScheme`, `IsValidHTTPURLScheme`, `RedactUserinfo`, `RedactUserinfoInURLError`, JSON/text/binary marshal untuk `urlutil.URL`.
  - `validate`: `Empty`, `EmptySlice`, `GreaterThan`, `LessThan`, `Nil`, `NotNilInterface` (disatukan ke `not_nil<T: ?Sized>`), `EqualFunc` (hanya komentar TODO di Go).
  - `container`: `MapSet.Union`, `MapSetToStringFunc`, `SortedSliceSet.Union`, `SortedSliceSet.Intersection`, `RingBuffer.Current`, `SliceSet` (hanya komentar TODO di Go).
  - `stringutil`: `Chunk` (hanya komentar TODO di Go).
  - `mathutil/randutil` (hanya dipakai di test `dnsproxy`).
  - `hostsfile`: `Record.UnmarshalTextEachSublice` (helper benchmark internal), `DefaultHostsPaths` cabang Windows/Darwin (ADR-010: Linux saja).
