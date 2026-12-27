# agh-slice (M1)

Irisan tipis: filter, cache, dan forward lewat UDP, TCP, DoT, dan DoH. Menerima
baris perintah dan bagian `AdGuardHome.yaml` yang dibaca `rust/oracle/goslice`.
Tanpa API, query log, dan statistik.

## Isi

- `agh-dnsproxy`: `ListenerConfig` punya `tls`, `https`, `tls_config`, dan
  `udp_sockets`. DoT ada di `server.rs`, DoH (HTTP/1.1 dan 2) di `https.rs`.
  Scope 5 memakai ulang keduanya.
- `agh-slice`: `config.rs` (saphyr), `block.rs` (balasan blokir seperti
  `goslice`), `main.rs`.

## Balasan blokir

`block.rs` dan `oracle/goslice` mengikuti AGH mode `default` (mode lain
ditolak saat start): aturan jaringan dan aturan hosts (`0.0.0.0 nama`, banyak
IP), allowlist dari `whitelist_filters`, `blocked_response_ttl`. Blokir tanpa
IP menjawab `0.0.0.0` atau `::`; HTTPS dijawab kosong; qtype lain dijawab
kosong dengan SOA; OPT disalin; nama dikompresi.

`filters_as_adguard_home` membandingkan dengan `bin/agh-go` lewat UDP dan DoT:
A, AAAA, HTTPS, MX, TXT, CNAME, SOA, PTR, polos dan EDNS.

## Terbukti lewat pengukuran

- Satu socket UDP `SO_REUSEPORT` per worker. Dengan satu socket, miss c=32
  turun dari 98k ke 42k QPS dan block c=32 dari 363k ke 130k.
- Job UDP di-poll sekali di task penerima; hanya yang belum selesai di-spawn.
  Dengan spawn selalu, block c=32 turun dari 363k ke 275k QPS (p99 sedikit
  lebih baik: 329 lawan 408 us).
- Upstream UDP: `send` lewat socket std sebelum didaftarkan ke tokio. Miss c=1
  p50 61 ke 56 us.
- Ditolak: 4 worker (hasil campur). Alokator lain tidak dicoba.

## Beda dengan Go yang diketahui

Dari pembacaan kode, belum ada di irisan ini maupun di `goslice`:

- `refuse_any` (AGH menjawab ANY dengan NOTIMP).
- Filter balasan upstream (target CNAME, IP A/AAAA, hint HTTPS).
- `$dnsrewrite`, `/etc/hosts`, DDR, canary Mozilla, `user_rules`.
- Balasan yang diteruskan (bit AD, DNSSEC) tidak dibandingkan dengan `agh-go`.

Lainnya:

- TLS rustls tidak punya cipher CBC TLS 1.2 (ADR-018).
- HTTP polos ke port DoH: Go membalas 400, di sini koneksi ditutup.
- DoH memutus handshake TLS dan header h1 yang belum selesai sesudah 60 s;
  `goslice` tanpa batas. h2 sama dengan Go: preface 10 s, lalu 2 s.
- Listener TCP, DoT, dan DoH mencoba `accept` lagi sesudah error. dnsproxy
  menghentikan listener TCP/DoT pada error apa pun.
- DoH: path seperti `//x` tidak di-redirect 301 seperti `ServeMux`; header
  `X-Real-IP` dan sejenisnya diabaikan.
- DoH3, DoQ, DNSCrypt tidak dilayani di irisan ini.

## Verifikasi

Dari `rust/`:

- `cargo test -p agh-slice` (butuh `bin/agh-go`): `tests/parity.rs` membangun `goslice` (butuh Go)
  lalu membandingkan balasan UDP, TCP, DoT (TLS 1.2 dan 1.3), DoH (h1 dan h2)
  untuk tiga kombinasi cache/filtering. TTL di atas 3500 disamakan. Semua
  header HTTP kecuali `date` dibandingkan. Ada juga uji batas waktu koneksi
  diam (lawan `goslice`), batas descriptor, dan berhenti saat koneksi terbuka.
- Seperti runtime Go, `main` menaikkan soft limit `RLIMIT_NOFILE` ke hard.
- Cross check aarch64: `aws-lc-sys` butuh compiler C aarch64 dan header libc
  yang tidak ada di mesin ini. `cargo check` lulus memakai clang dengan header
  x86 dan tiga header pengganti. Itu memeriksa kode Rust saja, bukan build C.

## Belum diuji

- Benchmark resmi 5 putaran (koordinator). Smoke 1 putaran `--lists both`
  (load average sampai 10): agh-slice lebih baik daripada `agh-go` dan `goslice`
  di semua skenario. `udp block c=1` daftar nyata paling tipis (p50 60 lawan
  69 us `agh-go`; satu run lain 64 lawan 60 us, sebelum perbaikan upstream).
- Fuzz `agh-dnsproxy` sesudah perubahan listener: 600 s, 16.111 skrip, 0 beda,
  seed 2026122701.
- IPv6 dan bind wildcard untuk DoT/DoH; reload; batas koneksi; soak.
- Fuzz diferensial khusus DoH/DoT (parser paket sama dengan yang sudah difuzz).
- Review independen.
