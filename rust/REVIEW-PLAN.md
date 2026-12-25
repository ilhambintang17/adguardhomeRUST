# Review rencana dan harness, 2026-12-25

Seorang agen yang tidak menulis rencana memeriksa ADR dan harness. Ia membuat server Go dengan tujuh cacat sengaja, dan `dnsdiff` lama meloloskannya. Binary itu tersimpan di `bin/agh-mut` (tidak masuk git). Pakai untuk menguji harness.

| # | Temuan | Status |
|---|---|---|
| 1 | Timeout sepihak dan beda sementara tidak dihitung | selesai: `lost` dan `transient` punya batas |
| 2 | ID respons tidak dicek di luar UDP | selesai |
| 3 | ADR-006 tidak menjamin urutan aturan yang cocok | selesai: `ADR-006` diperbarui (`DECISIONS.md`) meniru pemilihan jendela 5-byte Go (`shortcut.go:66-83`) & urutan `match.go:177-193` |
| 4 | Setelan bawaan mati di semua skenario | sebagian besar selesai: `stock`, `access`, `denied` (diperbaiki `timeout` + `silent_udp`), `netnsdiff.py` (`0.0.0.0` & `::` di namespace lolos 7/7 Go vs Go). Belum: `ipset`, safebrowsing, parental, `fastest_addr` |
| 5 | Stub terlalu baik dan tidak mencatat | selesai: catatan query, `flaky`, `encrypted`, tipe record baru |
| 6 | Data lama, rotasi, dan rollback tidak diuji | sebagian besar selesai: restart silang ada, `rust/oracle/ageddata` (`bin/ageddata`) dibuat & teruji menghasilkan `stats.db` multi-hari + `querylog.json`/`.1` |
| 7 | Login berhasil dan sesi tidak pernah direkam | selesai: `rust/oracle/authdiff.py` (16/16 langkah, 0 beda Go vs Go) |
| 8 | Regexp Go dan crate `regex` berbeda | selesai: `ADR-013` ditulis (`DECISIONS.md`) |
| 9 | Scope 2 butuh tipe DNS dari scope 3; `aghuser` butuh bbolt | selesai: `MAP.md` diperbarui (`1b agh-dnsmsg`, `3b agh-bbolt`) |
| 10 | Beda palsu pada jawaban DDR | selesai |
| 11 | Tidak ada uji ubah setelan lalu tanya DNS | selesai: `live.go`, 39 langkah |
| 12 | M1 dibandingkan dengan Go penuh saja | sebagian selesai: `rust/oracle/goslice` (`bin/goslice`) & `ADR-019` dibuat; benchmark `goslice` vs `agh-go` belum dijalankan |
| 13 | Koneksi ditutup dan menggantung dianggap sama | selesai, termasuk pipelining |
| 14 | Belum ada keputusan untuk HTTP/3, X.509, YAML, kripto DNSCrypt, cipher CBC | selesai: `ADR-014`..`ADR-018` ditulis di `DECISIONS.md` (terverifikasi `rustls` `aws-lc-rs` mendukung ML-DSA, tanpa CBC/3DES) |

## Rincian yang mahal dicari ulang

- **Temuan 3.** Go menyimpan aturan di jendela 5 byte pertama yang kosong, atau yang paling sepi (`urlfilter/internal/lookup/shortcut.go:66-83`). Kecocokan keluar menurut urutan jendela, dan aturan pertama menang pada prioritas sama (`rules/match.go:177-193`). Aturan lain yang tidak cocok pun bisa membalik urutan: menambah `||ads.cxx^` membalik dua jawaban `$dnsrewrite` untuk `ads.com`. ADR-006 harus meniru pilihan jendela itu.
- **Temuan 8.** Dengan `(?i)`, 16 dari 37 pola berbeda. Hanya Go menerima `\Q..\E`, `[a[b]`, `a{,5}`, `x{`, `[\w-.]`, `\141`, `\0`. Hanya Rust menerima `a**`, `a{1001}`, `(?x)`, `\u0041`, `[a--b]`. Keduanya menerima `\<a`, `[a&&b]`, `[a~~b]` dengan arti berbeda. Urai sintaks Go lalu terjemahkan. Regexp tanpa shortcut dicoba pada setiap query, jadi kompilasi sekali dan simpan.
- **Temuan 9.** `agh-dnsmsg` harus selesai dan digabung sebelum `agh-urlfilter` dan `agh-dnsproxy`. Crate `agh-bbolt` harus ada sebelum scope 4, karena `aghuser` memakai `sessions.db`.
- **Temuan 14.** `override_tls_ciphers` menerima cipher CBC (`internal/aghtls/aghtls.go:53-73`). Menurut ingatan reviewer, `rustls` tidak punya. Periksa dulu.
