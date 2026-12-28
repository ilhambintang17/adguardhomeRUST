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
Keputusan: teks aturan ada di buffer per daftar, indeks berisi posisi `u32`. Pola tanpa sintaks regexp dicocokkan langsung. Regexp hanya untuk pola `/.../`, di cache berbatas. Untuk menjaga urutan aturan yang cocok (`$dnsrewrite`, tie-breaking prioritas sama), `ShortcutIndex` memakai pemilihan jendela 5-byte Go persis (`urlfilter/internal/lookup/shortcut.go:66-83`: jendela kosong pertama, atau paling sedikit isinya), urutan pemindaian jendela `URLLowerCase`, lalu `DomainIndex`, lalu `noIndex`, dan aturan pertama menang pada prioritas sama (`rules/match.go:177-193`).
Akibat: pencocok langsung wajib diuji terhadap regexp Go, dan urutan hasil `$dnsrewrite`/aturan dasar sama persis meski aturan lain yang tidak cocok ditambahkan.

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

## ADR-013: Penerjemah sintaks regexp Go (RE2) dan cache regexp
Konteks: crate `regex` berbeda dengan `regexp` Go (RE2), terutama pada `(?i)` (16/37 pola berbeda), `\Q..\E`, `[a[b]`, `a{,5}`, `x{`, `[\w-.]`, `\141`, `\0`, `\<a`, `[a&&b]`, `[a~~b]`, serta fitur khusus Rust (`a**`, `a{1001}`, `(?x)`, `\u0041`, `[a--b]`). Aturan regexp tanpa shortcut dicoba pada setiap query.
Keputusan: parser RE2 Go di `agh-urlfilter` memvalidasi dan menerjemahkan sintaks Go ke sintaks `regex` Rust yang ekuivalen (menolak fitur khusus Rust agar cocok `matchesNothing` di Go, dan meniru aturan ASCII/Unicode `(?i)` RE2). Regexp tanpa shortcut dikompilasi sekali dan disimpan di cache berbatas ukuran.
Akibat: aturan `/.../` memberi hasil identik terhadap Go di kasus fuzz diferensial.

## ADR-014: HTTP/3 dan DoQ memakai quinn + h3 + h3-quinn
Konteks: server dan upstream membutuhkan DoQ (RFC 9250) dan DoH3 (HTTP/3).
Keputusan: memakai `quinn = "=0.11.12"`, `h3 = "=0.0.9"`, dan `h3-quinn = "=0.0.12"` (sudah dicek kecocokan dependensinya ke `quinn ^0.11.7`).
Akibat: jalur TLS 1.3 QUIC berbagi konfigurasi `rustls` dan `tokio`.

## ADR-015: X.509, PEM, dan kunci privat TLS
Konteks: `aghtls` memeriksa rantai X.509, SAN (DNS & IP), masa berlaku, key type (`RSA`, `ECDSA`, `MLDSA`; menolak `ECDH`/X25519 dan `ED25519` dengan pesan error Go), dan memvalidasi kecocokan cert-key pair.
Keputusan: memakai `x509-parser = "=0.18.1"`, `rustls-pemfile = "=2.2.0"`, `rustls-pki-types = "=1.16.0"`, `pkcs1 = "=0.8.0"`, `pkcs8 = "=0.11.0"`, `sec1 = "=0.8.1"`, dan `rustls-webpki` / `rustls-platform-verifier` (serta `rcgen = "=0.14.12"` hanya untuk tes).
Akibat: verifikasi rantai memakai CA sistem Linux dan pesan error `aghtls` dipertahankan.

## ADR-016: Parser/emitter YAML config adalah port `go.yaml.in/yaml/v4`
Konteks: `AdGuardHome.yaml` dan migrasi skema 0 sampai 35 memakai `go.yaml.in/yaml/v4` v4.0.0. Masukan yang diterima, teks error, nomor baris, merge key, dan nilai bertipe terlihat oleh pengguna. `saphyr` dan `libyaml-safer` berbeda dari Go pada scanner, masukan yang diterima, atau diagnostik.
Keputusan: `agh-config/src/yaml/` mem-port reader, scanner, parser, composer, resolver, constructor, dan emitter Go. `agh-config` tidak memakai crate YAML untuk decode/encode config. `yaml::with_stack` menjalankan rekursi dokumen dalam pada thread dengan stack sebanding kedalamannya.
Akibat: perubahan versi YAML Go perlu dip-port manual dan dibuktikan dengan oracle/fuzz diferensial. Crate lain yang memakai `saphyr` di luar jalur config tetap mengikuti dependency crate masing-masing.

## ADR-017: Kripto DNSCrypt memakai ekosistem dalek dan RustCrypto
Konteks: server DNSCrypt v2 dari `AdguardTeam/dnscrypt` membutuhkan X25519, Ed25519, XChaCha20-Poly1305, dan XSalsa20-Poly1305 (NaCl `secretbox`).
Keputusan: memakai `x25519-dalek = "=2.0.1"`, `ed25519-dalek = "=2.2.0"`, `chacha20poly1305 = "=0.10.1"`, dan `crypto_secretbox = "=0.1.1"`.
Akibat: server UDP/TCP DNSCrypt tetap murni Rust tanpa C FFI libsodium.

## ADR-018: Cipher suite TLS dan ketiadaan CBC di rustls
Konteks: `aghtls.SaferCipherSuites()` di Go sudah membuang 11 suite 3DES/CBC lemah secara bawaan, tetapi `override_tls_ciphers` di Go tetap menerima nama CBC (`internal/aghtls/aghtls.go:53-73`). Diperiksa pada `rustls = "=0.23.49"`: baik provider `aws-lc-rs` maupun `ring` sengaja tidak mendukung suite CBC/3DES; namun `aws-lc-rs` mendukung sertifikat ML-DSA secara bawaan sejak `rustls` 0.23.44.
Keputusan: memakai `rustls` dengan provider `aws-lc-rs` (mendukung seluruh AEAD TLS 1.2/1.3, ML-DSA, dan `X25519MLKEM768`). `aghtls::parse_ciphers` mengenali nama cipher Go dan menolak suite CBC/3DES yang diminta lewat `override_tls_ciphers` dengan error eksplisit (perubahan perilaku yang terlihat pengguna hanya jika config memakai CBC lemah; dicatat untuk persetujuan pengguna saat Scope 4/5).
Akibat: satu stack TLS (`rustls` + `aws-lc-rs`) untuk HTTPS, DoT, DoQ, dan DoH3 tanpa OpenSSL.

## ADR-019: Pembanding irisan tipis Go untuk M1 dan anggaran CPU
Konteks: membandingkan M1 (`agh-slice`, tanpa HTTP/querylog/stats) hanya dengan `bin/agh-go` penuh menyamarkan biaya `dnsproxy` + `urlfilter` murni (Temuan 12).
Keputusan: membangun pembanding `rust/oracle/goslice` memakai `dnsproxy` + `urlfilter` saja dengan skenario dan daftar filter yang sama dengan `agh-slice`. Di M1, `agh-slice` wajib punya CPU per query, p50, p99, QPS, dan RSS lebih baik daripada `goslice` maupun `bin/agh-go` sebelum lanjut ke Scope 4.
Akibat: perbaikan performa jalur panas DNS diuji langsung tanpa noise HTTP/logger.

## ADR-020: Log tidak membuang baris dan tidak menghentikan runtime
Konteks: Go menulis log secara sinkron, jadi output macet menahan goroutine yang mencatat, bukan seluruh proses. Keputusan pengguna (lewat koordinator): tidak boleh ada baris hilang dan runtime tokio tidak boleh macet.
Keputusan: bila antrean 1 MiB penuh, pemanggil menunggu. Di runtime multi-thread lewat `tokio::task::block_in_place`, paling banyak 384 sekaligus (di bawah 512 thread blocking pool, di atas 300 query serentak bawaan). Selebihnya, dan runtime current-thread, menambah antrean tanpa menunggu.
Akibat: output macet menahan query yang mencatat, seperti Go, sementara timer dan task lain tetap jalan. Di luar batas itu memori antrean tumbuh selama output macet. `LocalSet` tidak boleh dipakai untuk kode yang mencatat log.

## ADR-021: Sepuluh agen dengan antrean build
Konteks: pengguna meminta 10 subagent sekaligus; RAM 12 GB dan disk sisa sekitar 20 GB tidak cukup untuk 10 build.
Keputusan: 9 penulis (satu per scope) dan 1 reviewer. Semua cargo lewat `rust/tools/slot.sh`: maksimal 3 build, 3 folder target bersama. Scope yang bergantung pada crate yang belum ada mendefinisikan trait di crate sendiri dan disambungkan sesudah penyedianya di-merge.
Akibat: urutan scope di `PROMPT.md` bagian 8 berlaku untuk merge, bukan untuk mulai menulis; ada kerja penyambungan tambahan.
