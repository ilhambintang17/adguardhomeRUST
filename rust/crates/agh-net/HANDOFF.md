# agh-net

`internal/aghnet` dan `internal/aghtls`.

## Ada
- `iface` (daftar interface, JSON web), `hosts` (HostsContainer), `ignore`, `staticip`, util (port, gateway, alamat, `IpMut`).
- `tls`: PEM, parser sertifikat X.509, verifikasi rantai, kunci privat, `load_tls_config`, `DefaultManager`, daftar cipher. Tanpa rustls: scope 12 membuat konfigurasi server dari `KeyPair` (DER) dan `cipher_suites()`.
- RSA dan ECDSA memakai `num-bigint`, hanya untuk operasi publik (cek kunci, verifikasi). Bukan constant-time; jangan dipakai untuk menandatangani.

## Uji
`cargo test -p agh-net` (butuh Go untuk oracle `rust/oracle/config`). Fuzz differential: `AGH_FUZZ_SECONDS=600` pada `--test tls damaged` dan `--test net as_go`.

## Celah (belum sama dengan Go)
- Name constraint email dan URI hanya dicek encoding-nya, tidak diterapkan pada rantai. Constraint DNS/IP diterapkan secara ringkas; teks error untuk kasus langka bisa berbeda.
- Validasi certificate policy (`requireExplicitPolicy` dan sejenisnya) dan daftar SPKI yang tidak dipercaya tidak diport.
- Pool root sistem, `/opt/etc/ssl/certs`, dan `interfaces()` belum dibandingkan dengan Go pada host nyata. `set_static_ip` dan `gateway` tidak pernah dijalankan pada sistem nyata; `set_static_ip` belum punya tes.
- `check_port` dengan zona: nama zona tak dikenal dianggap angka atau 0; belum diuji.
- Belum diport: `CheckOtherDHCP` (butuh codec DHCP, scope 6), `ParseBootstraps`, `UpstreamHTTPVersions` (tipe `agh-dnsproxy`).
- Waktu UTCTime tanpa detik pada nilai atribut nama tidak dinormalkan.
