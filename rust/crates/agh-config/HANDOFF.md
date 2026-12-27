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

## Belum

- Belum ada pemakai crate ini (Scope 12, `agh-home`).
- Penulisan konfigurasi saat berjalan (`config.write`) adalah tugas pemakai:
  `to_yaml()` lalu `agh_os::renameio::write_file`.
- Validasi yang butuh sistem (port sudah terpakai, sertifikat TLS, antarmuka
  DHCP) ada pada pemiliknya masing-masing.
