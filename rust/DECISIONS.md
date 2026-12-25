# Keputusan (ADR)

Tanggal semua keputusan: 2026-12-25. Status: diterima, kecuali ditulis lain.

## ADR-001: Pembanding memakai proses Go utuh, bukan jembatan cgo
Konteks: 24 dari 26 ekspor `aghnet` dan 5 dari 6 ekspor `aghuser` tidak bisa menyeberang cgo.
Keputusan: setiap scope punya oracle Go di `rust/oracle/<scope>/` yang membaca JSONL dan menulis JSONL. Aplikasi utuh diuji dengan `app replay` (HTTP) dan `rust/oracle/dnsdiff` (DNS).
Akibat: `rust-anything obligations` tetap mencatat 218 ekspor tanpa kasus. Angka itu dilaporkan apa adanya.

## ADR-002: Tidak ada front door
Konteks: handler HTTP dan server DNS berbagi state di memori.
Keputusan: binary Rust baru dipakai penuh mulai scope 12. Sebelum itu ada binary irisan (M1).

## ADR-003: Runtime tokio, TLS rustls, QUIC quinn, HTTP hyper
Keputusan: versi terkunci di `Cargo.toml` workspace. Mux HTTP ditulis sendiri, karena pola `net/http` Go (pembersihan path, 301, 405) harus sama persis.
Akibat: tidak memakai axum.

## ADR-004: Codec paket DNS ditulis sendiri
Konteks: jawaban harus sama dengan `miekg/dns`: kompresi nama, batas truncation, teks RR di query log, dan toleransi terhadap paket rusak. `hickory-proto` memvalidasi dan menyusun ulang data dengan aturan sendiri, dan membuat banyak alokasi per paket.
Keputusan: crate `agh-dnsmsg` meniru perilaku `miekg/dns`. `hickory-proto` hanya boleh dipakai di tes.
Akibat: codec wajib lolos fuzz diferensial terhadap `miekg/dns`.

## ADR-005: Tidak memakai hickory-server, hickory-resolver, atau crate dnscrypt
Keputusan: cache, mode upstream, fallback, dan bootstrap mengikuti `dnsproxy`. Sisi server DNSCrypt di-port dari `AdguardTeam/dnscrypt`.

## ADR-006: Aturan filter disimpan sebagai byte di satu buffer
Konteks: Go menyimpan satu regexp per aturan yang pernah cocok, sekitar 83% heap.
Keputusan: teks aturan ada di buffer per daftar, indeks berisi posisi `u32`. Pola tanpa sintaks regexp dicocokkan langsung. Regexp hanya untuk pola `/.../`, di cache berbatas.
Akibat: pencocok langsung wajib diuji terhadap regexp Go.

## ADR-007: Updater nonaktif
Keputusan: route `/control/update` dan `/control/version.json` tetap ada dan berperilaku seperti `--no-check-update`. `--update` menolak dengan pesan jelas. Rilis resmi adalah binary Go dan akan menimpa versi Rust.

## ADR-008: Format bbolt dan gob dipertahankan
Konteks: pengguna harus bisa kembali ke versi Go.
Keputusan: Rust membaca dan menulis `stats.db` dan `sessions.db` dalam format bbolt, dan isi statistik dalam gob.
Akibat: rollback tidak butuh konversi. Pembaca dan penulis bbolt minimal ditulis sendiri dan diuji dua arah.

## ADR-009: Dekoder JSON dan YAML dengan pesan error Go
Konteks: teks error `encoding/json` dan `go.yaml.in/yaml/v4` muncul di balasan API. Go 1.27 memakai implementasi JSON v2.
Keputusan: crate `agh-base` punya pohon JSON sendiri dan konversi bertipe dengan pesan yang sama.

## ADR-010: Target Linux x86_64
Keputusan: `aarch64-unknown-linux-gnu` hanya dicek kompilasinya. Windows, macOS, dan BSD di luar lingkup.

## ADR-011: Error adalah teks berantai
Keputusan: error Go menjadi enum atau struct bila ada kode yang memeriksa jenisnya, dan `agh_base::Error` berisi teks bila hanya ditampilkan.

## ADR-012: Log ditulis sendiri dengan format AdGuard
Konteks: format teks `2026/12/25 23:16:05.708013 [error] dnsproxy: pesan kunci=nilai` dibaca skrip pengguna.
Keputusan: `agh_os::log::Logger` meniru `slogutil` (awalan, atribut, level), tanpa `tracing`.
