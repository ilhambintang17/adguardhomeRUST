# agh-user

`internal/aghuser`: user web, bcrypt, sesi di `sessions.db` (lewat `agh-bbolt`, dibaca dua arah oleh Go).

## Uji
`cargo test -p agh-user` (butuh Go). Fuzz differential: `AGH_FUZZ_SECONDS=600`, tes `session_records_go` dan `bcrypt_go` (cost di atas 10 dilewati di fuzz karena terlalu lama).

## Beda dari Go
- Kunci record sesi kurang dari 16 byte: Go panic, di sini error dengan teks panic itu (`KNOWN_BUGS.md`).
- Salt bcrypt yang berisi pemisah baris ditolak.
- Implementasi ditulis sebelum tesnya (siklus "tes gagal dulu" tidak dijalankan).
