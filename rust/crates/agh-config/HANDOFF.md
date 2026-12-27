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
- Pesan konflik rute menyebut `internal/configmgr/http.go:105` tanpa direktori
  sumber.

## Status verifikasi 2026-12-28

- Kasus terbuka lama (`fuzz-600s-port3-0`) kini di `tests/cases/fixed/`. Sebab:
  Go menerapkan merge key sebelum melihat tipe tujuan, jadi mapping yang
  didekode ke skalar/sequence bisa gagal dengan error merge. Diperbaiki di
  `Target::mapping` bawaan (`yaml/construct.rs`); tiga fixture tambahan.
- `cargo test -p agh-config`: 4 load, 9 oracle, 0 gagal. fmt, clippy workspace
  `-D warnings`, `cargo check` aarch64: lulus.
- Fuzz 600 s seed `2026122601`: 486.487 dokumen, 0 beda.
- Fuzz 600 s seed `7319045521`: 465.076 dokumen, 0 beda.
- Oracle test yang menerima urutan acak Go tidak bisa menutupi beda: keluaran
  Rust harus sama byte demi byte dengan salah satu keluaran Go (256 run). Diuji
  oleh `only_an_order_of_go_is_accepted`. Batasnya: urutan yang jarang diberikan
  Go tetap diterima, dan itu memang perilaku Go.
- urlfilter diukur ulang (3 run Rust, 100 ribu aturan sintetis): 157,45-158,11
  B/rule, klaim 158,02 cocok. Go 1 run: 6828,69 B/rule sesudah hit pass (hampir
  semuanya regexp terkompilasi; index saja sekitar 420 B/rule).
- Belum diuji: fuzz satu jam (gate akhir); `cargo test --workspace` tidak
  dijalankan ulang di putaran ini.

## Perbaikan review (2026-12-27)

- `yaml::with_stack` untuk dokumen dalam, scan rune terpotong linear, key NaN
  dan `-0.0` diperbaiki.
- `reader.rs` port `updateBuffer` apa adanya; `scanner.rs` memanggilnya di
  tempat yang sama dengan Go. Saat versi yaml di `go.mod` naik, titik panggil
  `cache(n)` harus diperiksa ulang.
- Key waktu meniru pointer lokasi Go (`Timestamp::go_key`). Urutan key waktu
  acak di Go, jadi fixture hanya memakai nilai yang tidak bergantung urutan.

### Usulan teks ADR untuk koordinator (mengganti ADR-016)

## ADR-016: Parser/emitter YAML adalah port `go.yaml.in/yaml/v4`
Konteks: `AdGuardHome.yaml` dan 35 migrasi memakai `go.yaml.in/yaml/v4` v4.0.0;
masukan yang diterima, teks error, dan nomor baris terlihat pengguna. `saphyr`
dan `libyaml-safer` berbeda dari Go pada ketiganya.
Keputusan: tidak memakai crate YAML. `agh-config/src/yaml/` adalah port tulisan
tangan (reader, scanner, parser, composer, resolver, constructor, emitter),
diuji diferensial dengan `rust/oracle/config`. Rekursi atas dokumen yang dalam
berjalan di thread dengan stack sebanding kedalamannya (`yaml::with_stack`),
pengganti stack goroutine yang tumbuh.
Akibat: perbaikan upstream harus di-port manual saat versi yaml di `go.mod`
naik; fixture dan fuzz tanpa suppression wajib tetap 0 beda.

### Catatan untuk `KNOWN_BUGS.md` (diisi koordinator)

- Pesan key ganda dibatasi: sesudah 1000 laporan, tiap key berikutnya hanya
  dilaporkan sekali; Go melaporkan semua pasangan (kuadratik; 60 baris sama: Go
  93301 byte, Rust 54558 byte). Batas dipertahankan supaya memori linear.
- Urutan key waktu dan NaN terhadap angka acak di Go.
- Ditiru dari Go: key NaN tidak pernah sama, dan nilainya ditulis `null`.
- Dokumen yang butuh stack di atas 1 GiB ditolak dengan `exceeded max depth`;
  Go mati pada batas yang sama.

## Belum

- Belum ada pemakai crate ini (Scope 12, `agh-home`).
- Penulisan konfigurasi saat berjalan (`config.write`) adalah tugas pemakai:
  `to_yaml()` lalu `agh_os::renameio::write_file`.
- Validasi yang butuh sistem (port sudah terpakai, sertifikat TLS, antarmuka
  DHCP) ada pada pemiliknya masing-masing.
