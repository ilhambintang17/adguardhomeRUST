# agh-base: serah terima

Branch `s1-base`, worktree `.worktrees/s1-base`. Aturan kerja: `rust/AGENTS.md`.

## Selesai (tes unit dan oracle lolos)
- `bytestring`, `error`, `quote`, `strconv`, `duration`, `lower`, `netip`, `idna` (commit 90149321).
- `netutil` dengan `mac`, `reversed`, `subnet` (commit 2a7adb1a).
- `url`: selesai diperbaiki (`validate_http_url` kini memakai `lower::equal_fold`), oracle Go (`oracle/base/url.go`, `tests/ops/url.rs`) terhubung dan lolos (1.173.000 kasus acak 15 detik, 0 perbedaan, termasuk konstruksi `Url` langsung dan `to_bytes`), serta 6 tes unit port Go stdlib & `urlutil` lolos.
- `tables.rs` dibuat oleh `rust/oracle/base/gentables`, jangan diedit dengan tangan.

- `mathutil`, `stringutil`, `validate`, `container`, `hostsfile`: tes Go yang dipakai sudah di-port, oracle terhubung (`tests/ops/`), 0 perbedaan.
- Fuzz diferensial 600 detik terakhir (seed 1798299783): 31.184.800 kasus acak, 0 perbedaan. fmt, clippy, test workspace, dan check aarch64 lolos.

## Perhatian untuk crate lain
- `netip::Addr` dan `AddrPort` hanya `Clone`, bukan `Copy`: zona panjang dibagi lewat reference count. `Prefix` tetap `Copy`.
- `to_text`, `to_string_expanded` (dan `to_bytes`) mengembalikan `ByteString` dengan byte zona apa adanya. `Display` mengganti byte non-UTF-8, jadi jangan dipakai bila teksnya adalah data.

## Belum diuji
- Log debug `hostsfile.DefaultStorage.HandleInvalid` tidak di-port (`agh-base` tanpa logger). Pemanggil yang butuh log bisa membungkus `Set::handle_invalid`.
- Set, ring buffer, dan `validate` hanya dibandingkan dengan tipe string, `i64`, `f64`, dan `Duration`.
- `validate::equal` memakai `Display`; untuk float berikan `strconv::Float` agar teksnya sama dengan `%v`.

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
