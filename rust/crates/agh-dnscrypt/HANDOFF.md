# agh-dnscrypt

Oracle Go DNSCrypt v0.0.3 dan DNS stamps di commit `b0a69d04`. Snapshot berikut
menyimpan parser stamp Rust, tes oracle, dan manifest. Modul `certificate`,
`client` dan `server` yang dirujuk `src/lib.rs` masih perlu diimplementasikan.

- Jalankan `go test ./rust/oracle/dnscrypt` dari akar worktree. Jalankan
  `cargo test -p agh-dnscrypt --test oracle -- --nocapture` dari `rust/` dan
  catat kegagalan awal. Bukti Rust belum tersedia.
- Uji interoperabilitas klien/server Go dan Rust dua arah, UDP dan TCP, serta
  dua construction NaCl-compatible. Pakai library kriptografi sesuai manifest.
  Penulis memilih `crypto_secretbox` 0.1.1 dengan fitur chacha20 dan salsa20
  untuk interoperabilitas protokol.
- Setelah kasus tetap cocok, fuzz parser 600 s, jalankan gate workspace dan
  aarch64, lalu minta review independen sebelum merge.
