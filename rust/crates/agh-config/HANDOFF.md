# agh-config

`internal/configmigrate` (skema 0 sampai 35, bertahap maupun langsung) dan model
berkas `AdGuardHome.yaml` dari `internal/home` serta `internal/configmgr`: muat,
nilai default, validasi, dan tulis ulang dengan urutan kunci dan format yang sama.

## API

- `load(conf_path, &LoadOptions)` membaca berkas, meng-upgrade skema, menulis
  balik bila berubah (mode 0600), lalu decode dan validasi.
- `parse(body, &LoadOptions)` sama tanpa baca dan tulis berkas konfigurasi.
  Migrasi dari versi sangat lama tetap menghapus berkas di `work_dir`.
- `Config::default_config()`, `Config::to_yaml()`.
- `migrate::Migrator { working_dir, data_dir, legacy_no_etc_hosts }.migrate(body, target)`.
- `LoadError.warnings` dan `Loaded.warnings` harus dicatat ke log oleh pemanggil.

## YAML

Tidak memakai crate YAML. `src/yaml` adalah port `go.yaml.in/yaml/v4` v4.0.0
(reader, scanner, parser, composer, resolver, constructor, emitter). Ini
menyimpang dari ADR-016 (saphyr): parser lain berbeda dalam masukan yang
diterima, teks error, dan nomor baris. `libyaml-safer` sempat dicoba dan ditolak
karena berbeda dari Go pada scanner.

Komentar tidak disimpan, seperti Go saat decode ke struct.

## Uji

`tests/oracle.rs` membangun `rust/oracle/config` dengan `go build` (butuh Go) dan
membandingkan hasil byte demi byte. Yang dinormalkan: UID acak, salt bcrypt,
nama tipe cermin oracle, dan direktori sumber Go pada pesan konflik rute.

- `AGH_FUZZ_SECS` (default 10) dan `AGH_FUZZ_SEED` mengatur `random_documents`.
- Temuan disimpan ke `target/tmp/difference-N.yaml`; jadikan kasus di
  `tests/cases/fixed/`.
- `tests/load.rs` menguji baca dan tulis berkas.

## Perbedaan yang diketahui

Lihat `rust/KNOWN_BUGS.md`, bagian "Perilaku Go yang tidak ditiru". Selain itu:

- `%#v` untuk kunci map yang tidak bisa di-hash mencetak float tanpa bentuk
  eksponen dan waktu sebagai `time.Time{}`.
- Error reader (byte UTF-8 rusak, karakter kontrol) dilaporkan pada kelipatan 512
  byte; Go bergantung pada cara buffernya diisi.
- Pesan konflik rute menyebut `internal/configmgr/http.go:105` tanpa direktori
  sumber.

## Status verifikasi 2026-12-26

Scope ini belum selesai dan belum boleh dilaporkan PASS.

- `cargo clippy --workspace --all-targets -- -D warnings` lulus.
- `cargo fmt --all` sudah dijalankan setelah pemeriksaan format menemukan
  perbedaan.
- `a_string_must_be_utf8` sekarang memakai byte UTF-8 mentah yang rusak; tes
  terfokus lulus dengan error upgrade yang sama seperti parser. Fixture lama
  memakai `!!binary /w==`, yang diterima Go sebagai string ber-byte bebas.
- Run `cargo test --workspace` terakhir dengan `GOCACHE` di `rust/target/tmp`
  melewati tes paket-paket sebelumnya. `agh-config/tests/oracle.rs` masih gagal:
  `fixed_cases` dengan 40 perbedaan operasi dan `random_documents` dengan 12.
- `fixed_cases` belum lulus. Run smoke 10 detik, seed `2026122601`, memeriksa
  2.267 dokumen dalam 2,38 detik dan menemukan 12 perbedaan. Semua input sudah
  disimpan dengan awalan `fuzz-600s-seed-2026122601-smoke-` di
  `tests/cases/fixed/`.
- Perbedaan yang tersisa mencakup pemilihan error reader UTF-8 versus error
  parser. Perilakunya bergantung pada token lookahead dan state parser; memaksa
  error reader lebih awal memperbaiki sebagian fixture tetapi membuat Go
  mismatch pada fixture lain. Jangan menambahkan suppression atau menghapus
  fixture.
- Fuzz 600 detik belum terpenuhi. Run sebelumnya berhenti setelah 400 kasus
  dalam 1,96 detik dengan 12 perbedaan; hasil itu hanya catatan historis.
- `cargo check --target aarch64-unknown-linux-gnu` terblokir karena
  `aarch64-linux-gnu-gcc` tidak terpasang; `aws-lc-sys` membutuhkan compiler C
  lintas tersebut.

### Usulan ADR-016 untuk koordinator

Izinkan `agh-config` mempertahankan parser YAML mandiri di `src/yaml/` sebagai
port `go.yaml.in/yaml/v4` v4.0.0. Pengujian yang ada menunjukkan `saphyr` dan
`libyaml-safer` berbeda dari Go pada input yang diterima, urutan error, dan
nomor baris. Usulan ini bukan bukti kesetaraan; parser masih harus meluluskan
fixture dan fuzz tanpa suppression sebelum scope dapat dinyatakan selesai.

## Belum

- Belum ada pemakai crate ini (Scope 12, `agh-home`).
- Penulisan konfigurasi saat berjalan (`config.write`) adalah tugas pemakai:
  `to_yaml()` lalu `agh_os::renameio::write_file`.
- Validasi yang butuh sistem (port sudah terpakai, sertifikat TLS, antarmuka
  DHCP) ada pada pemiliknya masing-masing.
