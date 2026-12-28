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

Sesuai ADR-016, tidak memakai crate YAML. `src/yaml` adalah port tulisan tangan
`go.yaml.in/yaml/v4` v4.0.0 (reader, scanner, parser, composer, resolver,
constructor, emitter). `saphyr` dan `libyaml-safer` berbeda dari Go pada masukan
yang diterima, teks error, dan nomor baris.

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
- Oracle test yang menerima urutan acak Go membandingkan keluaran Rust byte demi
  byte dengan salah satu dari 256 keluaran Go. Diuji oleh
  `only_an_order_of_go_is_accepted`. Sampel terbatas ini dapat menolak urutan Go
  yang mungkin tetapi tidak muncul dalam 256 run; ia tidak membuktikan semua
  permutasi acak Go sudah tercakup.
- Go baseline legacy-file cleanup: PASS (0,023 s). Regex memilih subtest 1, 2,
  11, 12, 21, 22, 31, dan 32. Subtest 1 (schema 0→1) menyisakan hanya
  `Corefile`; subtest 2 (schema 1→2) menyisakan hanya `dnsfilter.txt`. Exact
  command from the worktree root:

  ```sh
  rtk env GOCACHE=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/gocache-scope4 \
    TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s2-urlfilter/rust/target/tmp/scope4-go \
    go test -v -count=1 -run '^TestMigrations/(1|2)$' ./rust/oracle/config
  ```

  Test Rust `legacy_files_removed_by_v1_and_v2` ada di commit `d79f74f` dan
  menguji target 1, 2, serta 0→2. `Oracle::call` sekarang mempertahankan field
  Go `remaining_legacy_files` pada hasil operasi khusus ini. Exact Rust RED dan
  GREEN belum dijalankan karena lane Cargo dipakai scope lain; jangan klaim
  parity sebelum tes diferensial dijalankan.
- Audit statis skema (tanpa build): Go `TestMigrations` menguji target
  `1..35` dari fixture `v1..v35`. Input v31 memang mulai dari schema 29, bukan
  30; Rust `tests/oracle.rs::upstream_fixtures` juga membandingkan output
  `v30` (schema 30) ke target 31. `upstream_fixtures` membaca input dan output
  semua fixture lalu membandingkan Go/Rust untuk setiap target `0..36`, jadi
  seluruh langkah adjacent `0→1` sampai `34→35` punya input; tidak ditemukan
  celah transisi. Kasus per-langkah yang memang ada di tes internal Go
  dipetakan oleh `upstream_migration_cases`; langkah tanpa tes internal khusus
  tetap masuk fixture differential. Ini pemeriksaan mapping, bukan hasil tes
  baru.
- Exact Rust commands queued for the Cargo lane:

  ```sh
  rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test -p agh-config --test oracle legacy_files_removed_by_v1_and_v2 -- --exact --nocapture
  rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test -p agh-config --test oracle upstream_fixtures -- --exact --nocapture
  rtk env RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh cargo test -p agh-config --test oracle upstream_migration_cases -- --exact --nocapture
  ```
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

### Catatan untuk `KNOWN_BUGS.md` (diisi koordinator)

- Pesan key ganda dibatasi: sesudah 1000 laporan, tiap key berikutnya hanya
  dilaporkan sekali; Go melaporkan semua pasangan (kuadratik; 60 baris sama: Go
  93301 byte, Rust 54558 byte). Batas dipertahankan supaya memori linear.
- Urutan key waktu dan NaN terhadap angka acak di Go.
- Ditiru dari Go: key NaN tidak pernah sama, dan nilainya ditulis `null`.
- Go yaml/v4 dan Rust sama-sama menolak kedalaman YAML di atas 10.000 dengan
  `exceeded max depth`. Batas stack 1 GiB di `yaml::with_stack` adalah batas
  alokasi stack thread, bukan batas parser YAML; scanner membatasi kedalaman
  sebelum batas alokasi tersebut tercapai.

## Belum

- Belum ada pemakai crate ini (Scope 12, `agh-home`).
- Penulisan konfigurasi saat berjalan (`config.write`) adalah tugas pemakai:
  `to_yaml()` lalu `agh_os::renameio::write_file`.
- Validasi yang butuh sistem (port sudah terpakai, sertifikat TLS, antarmuka
  DHCP) ada pada pemiliknya masing-masing.
