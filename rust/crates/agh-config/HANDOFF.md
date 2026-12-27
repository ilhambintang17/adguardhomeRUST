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

### Perbaikan review (2026-12-27)

Diperbaiki: stack overflow pada dokumen dalam (`yaml::with_stack`), waktu
kuadratik pada rune terpotong di akhir berkas, dan key NaN serta `-0.0` pada map
ber-key bukan string. Status di atas tentang fuzz 600 detik tidak berlaku lagi:

- `reader.rs` kini port `updateBuffer` apa adanya (decode saat diminta) dan
  `scanner.rs` memanggilnya di tempat yang sama dengan Go; model heuristik BOM
  dan error reader dibuang. Saat versi yaml di `go.mod` naik, titik panggil
  `cache(n)` harus diperiksa ulang.
- 8 masukan yang dulu di `tests/cases/open/` sekarang di `tests/cases/fixed/`
  dan lulus.
- Key waktu meniru pointer lokasi Go (`Timestamp::go_key`); lokasi lokal dari
  `agh_json::location::Location::local`. Urutan key waktu yang berbeda acak di
  Go, jadi fixture hanya memakai nilai yang tidak bergantung urutan.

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

- Pesan key ganda dibatasi sekitar 1000 laporan; Go tidak membatasi (60 baris
  sama: Go 93301 byte, Rust 54558 byte). Batas dipertahankan.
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

## Titik henti 2026-12-27 (WIP, dihentikan karena batas pemakaian)

Selesai: port `updateBuffer` dan titik panggil scanner; key waktu; `%#v` waktu,
float, dan urutan key seperti `fmt`; key merge bukan string di map string
(termasuk error key koleksi); oracle test menerima salah satu urutan acak Go.
`fixed_cases` lulus (termasuk semua temuan fuzz sebelumnya), clippy workspace
dan fmt lulus.

Belum: `tests/cases/open/fuzz-600s-port3-0.yaml` adalah satu beda yang muncul di
run fuzz yang dihentikan (belum diperiksa; pastikan memang dari crate ini).

Belum diverifikasi dengan kode akhir: `cargo test -p agh-config` penuh,
`cargo check` aarch64, fuzz 600 detik kedua seed (dihentikan di tengah).

Perintah lanjut (dari `rust/` worktree, `export RUSTUP_TOOLCHAIN=1.97`,
`S=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh`):

    cp crates/agh-config/tests/cases/open/*.yaml crates/agh-config/tests/cases/fixed/
    sh $S cargo test -p agh-config --test oracle fixed_cases
    sh $S cargo test -p agh-config
    AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 sh $S cargo test -p agh-config --test oracle random_documents -- --nocapture
    AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=7319045521 sh $S cargo test -p agh-config --test oracle random_documents -- --nocapture
    sh $S cargo clippy --workspace --all-targets -- -D warnings
    sh $S cargo fmt --all -- --check
    sh $S cargo check --target aarch64-unknown-linux-gnu -p agh-config
