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

Scope ini belum selesai dan belum boleh dilaporkan PASS. Parser, reader, migrasi,
dan fixture ada pada commit lokal `5073197c` (`wip: agh-config YAML reader
parity`) di branch `s2-urlfilter`; follow-up lint fix dan bukti di bawah sedang
disiapkan untuk commit berikutnya.

- Run fuzz pertama setelah perubahan tanpa suppression berhenti lebih awal pada
  220,54 s: 64.914 dokumen, seed `2026122601`, 12 perbedaan. Semua input
  disimpan di `tests/cases/fixed/fuzz-600s-seed-2026122601-000.yaml` sampai
  `-011.yaml`; run itu gagal dan bukan bukti durasi fuzz terpenuhi.
- Setelah perbaikan reader/refill dan parser UID, empat operasi pada fixture
  `fuzz-600s-seed-2026122601-05.yaml` masih beda: `Yaml`, `Migrate { target: 35,
  legacy: false }`, `Migrate { target: 35, legacy: true }`, dan `Load {
  legacy: false }`. Go memberi `yaml: line 43: did not find expected key` pada
  semuanya (migrasi/load membungkus pesan). Pemodelan refill lookahead empat
  karakter di `check_token_start`, sebelum buffer diperluas, membuat keempatnya
  lulus; BOM fixture itu berada pada byte 1020, sebelum batas refill 1024.
- `fixed_cases` terakhir lulus 1/1, 0 beda, 0,98 s dengan
  `cargo test --manifest-path rust/Cargo.toml -p agh-config --test oracle
  fixed_cases -- --nocapture`.
- Smoke 10 detik lulus: seed `2026122601`, 3.085 dokumen, 0 beda, 10,19 s.
- Fuzz diferensial 600 detik tanpa suppression lulus: seed `2026122601`,
  177.021 dokumen, 0 beda, 600,19 s. Ini memenuhi run fuzz 600 detik crate ini;
  fuzz satu jam per parser pada gate akhir masih wajib.
- Perintah untuk smoke dan fuzz menggunakan `rust/tools/slot.sh cargo test
  --manifest-path rust/Cargo.toml -p agh-config --test oracle random_documents
  -- --nocapture` dengan `RUSTUP_TOOLCHAIN=1.97`, `CARGO_BUILD_JOBS=2`,
  `AGH_FUZZ_SEED=2026122601`, dan `AGH_FUZZ_SECS=10` atau `600`.
- `cargo test -p agh-config --test oracle -- --nocapture` pernah lulus 5/5,
  termasuk 2.835 dokumen seed 1 tanpa perbedaan dan `upstream_fixtures`; run
  tersebut mendahului fixture dan refill BOM terakhir.
- Tidak ada suppression perbedaan. Fixture baru menangkap beda nomor baris
  parser pada input dua BOM, flow sequence, dan CRLF; guard EOF dipersempit agar
  cocok dengan fixture itu sekaligus mempertahankan fixture BOM lama.
- `cargo fmt --manifest-path rust/Cargo.toml --all -- --check` lulus sesudah
  perbaikan lint terakhir.
- `cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D
  warnings` lulus sesudah satu `collapsible_if` diperbaiki di `scanner.rs`.
- `cargo test --manifest-path rust/Cargo.toml -p agh-config` lulus: 4 unit,
  5 oracle, 0 gagal; test oracle selesai dalam 58,60 s.
- `cargo check --manifest-path rust/Cargo.toml --target
  aarch64-unknown-linux-gnu -p agh-config` lulus dalam 4,88 s.
- `cargo test --manifest-path rust/Cargo.toml --workspace` tetap BLOCKED di
  sandbox: dengan `GOCACHE` lokal Go oracle terbentuk dan agh-config lulus 5/5,
  tetapi tujuh tes `agh-dnscrypt` gagal pada bind/connect loopback dengan
  `Operation not permitted`. `rootlesskit unshare -nm` juga gagal dimulai karena
  sandbox menolak fork (`operation not permitted`). Tidak ada tes dilewati atau
  diubah. Gate workspace penuh perlu dijalankan di runner yang mengizinkan
  namespace jaringan.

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
