# Review rencana dan harness, 2026-12-25

Seorang agen yang tidak menulis rencana memeriksa ADR dan harness. Ia membuat server Go dengan tujuh cacat sengaja, dan `dnsdiff` lama meloloskannya. Binary itu tersimpan di `bin/agh-mut` (tidak masuk git). Pakai untuk menguji harness.

| # | Temuan | Status |
|---|---|---|
| 1 | Timeout sepihak dan beda sementara tidak dihitung | selesai: `lost` dan `transient` punya batas |
| 2 | ID respons tidak dicek di luar UDP | selesai |
| 3 | ADR-006 tidak menjamin urutan aturan yang cocok | **ADR belum diubah**; daftar 4 dan 5 yang tumpang tindih sudah ada |
| 4 | Setelan bawaan mati di semua skenario | sebagian: `stock`, `access`, `denied`. Belum: `bind_hosts` 0.0.0.0 dan `::` di namespace, `ipset`, safebrowsing, parental, `fastest_addr` |
| 5 | Stub terlalu baik dan tidak mencatat | selesai: catatan query, `flaky`, `encrypted`, tipe record baru |
| 6 | Data lama, rotasi, dan rollback tidak diuji | sebagian: restart silang ada. Belum: `stats.db` dan `querylog.json` berumur beberapa hari |
| 7 | Login berhasil dan sesi tidak pernah direkam | belum: buat `rust/oracle/authdiff.py` |
| 8 | Regexp Go dan crate `regex` berbeda | **ADR belum diubah** |
| 9 | Scope 2 butuh tipe DNS dari scope 3; `aghuser` butuh bbolt | **MAP belum diubah** |
| 10 | Beda palsu pada jawaban DDR | selesai |
| 11 | Tidak ada uji ubah setelan lalu tanya DNS | selesai: `live.go`, 39 langkah |
| 12 | M1 dibandingkan dengan Go penuh saja | belum: bangun irisan Go yang sama, tetapkan anggaran CPU per query |
| 13 | Koneksi ditutup dan menggantung dianggap sama | selesai, termasuk pipelining |
| 14 | Belum ada keputusan untuk HTTP/3, X.509, YAML, kripto DNSCrypt, cipher CBC | **ADR belum ditulis** |

## Rincian yang mahal dicari ulang

- **Temuan 3.** Go menyimpan aturan di jendela 5 byte pertama yang kosong, atau yang paling sepi (`urlfilter/internal/lookup/shortcut.go:66-83`). Kecocokan keluar menurut urutan jendela, dan aturan pertama menang pada prioritas sama (`rules/match.go:177-193`). Aturan lain yang tidak cocok pun bisa membalik urutan: menambah `||ads.cxx^` membalik dua jawaban `$dnsrewrite` untuk `ads.com`. ADR-006 harus meniru pilihan jendela itu.
- **Temuan 8.** Dengan `(?i)`, 16 dari 37 pola berbeda. Hanya Go menerima `\Q..\E`, `[a[b]`, `a{,5}`, `x{`, `[\w-.]`, `\141`, `\0`. Hanya Rust menerima `a**`, `a{1001}`, `(?x)`, `\u0041`, `[a--b]`. Keduanya menerima `\<a`, `[a&&b]`, `[a~~b]` dengan arti berbeda. Urai sintaks Go lalu terjemahkan. Regexp tanpa shortcut dicoba pada setiap query, jadi kompilasi sekali dan simpan.
- **Temuan 9.** `agh-dnsmsg` harus selesai dan digabung sebelum `agh-urlfilter` dan `agh-dnsproxy`. Crate `agh-bbolt` harus ada sebelum scope 4, karena `aghuser` memakai `sessions.db`.
- **Temuan 14.** `override_tls_ciphers` menerima cipher CBC (`internal/aghtls/aghtls.go:53-73`). Menurut ingatan reviewer, `rustls` tidak punya. Periksa dulu.
