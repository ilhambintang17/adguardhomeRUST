# Scope 4 · Konfigurasi, jaringan, TLS, dan pengguna

Startup Go membaca konfigurasi dari disk, memigrasikan ke skema 35, lalu mengurai YAML ke struktur konfigurasi. Startup juga menerapkan nilai bawaan, validasi, opsi CLI, dan pengenal daftar filter. Ikuti urutan di [parseConfig](../../internal/home/config.go). Go menjalankan validasi tiap bagian secara terpisah. Struktur agregat di [configmgr.Config](../../internal/configmgr/config.go) menyediakan kontrak validasi tersendiri.

| Crate | Sumber Go | Bukti yang dibutuhkan |
|---|---|---|
| `agh-config` | `internal/configmigrate`, `internal/configmgr`, pembacaan dan penulisan di `internal/home/config.go` | Setiap transisi 0→1 sampai 34→35, migrasi langsung ke 35, input gagal, pemuatan ulang dan penulisan silang. Uji perubahan disk v1 dan v2 di direktori sementara. |
| `agh-net` | `internal/aghnet` | Bandingkan parse alamat dengan port bawaan, zona IPv6, subnet, bootstrap, pola ignore, pencarian interface, dan snapshot hosts. Uji interface dan hosts dengan stub atau fixture lokal. |
| `agh-net`, TLS | `internal/aghtls` | Uji parsing cipher, sertifikat/SAN dan pasangan kunci, status dan muat ulang ketika file berganti. Implementasi TLS mengikuti ADR-015 dan menunggu keputusan ADR-018 untuk cipher CBC. |
| `agh-user` | `internal/aghuser` | Uji pembuatan login, verifikasi hash Go, indeks pengguna dan penyimpanan sesi bbolt. Uji pembacaan sesi tulisan Go dan penulisan yang bisa dibaca Go. |

## Oracle JSONL

`go run ./rust/oracle/config` menerima satu permintaan per baris, lalu mengeluarkan `{"ok":...}` atau `{"err":"..."}`. `body` berisi base64 agar input YAML yang rusak tetap bisa diuji sebagai byte asli. Operasi kosong memilih `migrate`.

| `op` | Field | Hasil |
|---|---|---|
| `migrate` | `body`, `target`, `data_dir`, `legacy_no_etc_hosts`, `legacy_files` | YAML base64, `upgraded`, dan daftar file dummy yang tersisa. `data_dir` dipakai sebagai pola keluaran v29. |
| `addr_port` | `body`, `default_port` | Alamat beserta port atau error Go. |
| `subnet` | `body` | Prefix Go, termasuk bit host yang masih ada di input. |
| `ignore` | `values`, `hosts`, `enabled` | Daftar boolean mengikuti urutan `hosts`. |
| `ciphers` | `values` | ID cipher berurutan. Masukan `null` menghasilkan `null`, dan masukan `[]` menghasilkan `[]`. |
| `login` | `body` | Teks login atau error Go. |
| `validate` | `body`, `section` | `true` pada sukses atau error YAML/validasi persis dari Go. |
| `bootstrap` | `values` | Daftar resolver bootstrap ternormalisasi lewat `aghnet.ParseBootstraps` atau error Go. |
| `sessions` | `values` (daftar login valid), `db_file`, `session_steps` | Eksekusi `new`/`find`/`delete` pada `sessions.db` (`aghuser.DefaultSessionStorage`, menghapus sesi kedaluwarsa atau tanpa user di DB saat buka) + kembalikan `db_file` base64. |
| `tls_reload` | `tls_reload` (`cert1`/`key1`/`cert2`/`key2`) | Uji `aghtls.DefaultManager` memuat awal & reload berkas sertifikat saat event watcher masuk. |

`section` menerima `configmgr`, `clients`, `dhcp`, `dns`, `filtering`, `filter`, `http`, `log`, `os`, `querylog`, `statistics`, `tls`, dan `users`. `TestDirectMigrationsTo35` menguji migrasi langsung `input.yml` dari setiap versi `v1..v34` ke skema `35`.

## Transisi skema

Setiap baris memakai fixture Go asli di `internal/configmigrate/testdata/TestMigrateConfig_Migrate/vN`. `TestMigrations` membaca fixture langsung dan menguji JSONL sekaligus. Uji v5 memverifikasi hash memakai kata sandi sintetis fixture. Uji v29 mengganti placeholder path pada salinan dalam memori seperti tes Go.

| Tujuan | Perubahan yang diperiksa |
|---|---|
| 1 | Atur skema dan hapus `dnsfilter.txt`. |
| 2 | Pindahkan `coredns` ke `dns` dan hapus `Corefile`. |
| 3 | Ubah `bootstrap_dns` menjadi daftar. |
| 4 | Tambahkan `use_global_blocked_services` milik klien. |
| 5 | Pindahkan autentikasi lama ke daftar pengguna dengan bcrypt. |
| 6 | Pindahkan pengenal IP dan MAC klien ke `ids`. |
| 7 | Pindahkan konfigurasi DHCPv4 ke `dhcp.dhcpv4`. |
| 8 | Ubah `dns.bind_host` menjadi daftar `dns.bind_hosts`. |
| 9 | Ganti `autohost_tld` dengan `local_domain_name`. |
| 10 | Pertahankan upstream QUIC lama yang memakai port 784. |
| 11 | Pindahkan setelan OS ke bagian `os`. |
| 12 | Ubah interval query log dari hari menjadi durasi. |
| 13 | Pindahkan nama domain lokal ke bagian DHCP. |
| 14 | Pisahkan klien tersimpan dan sumber klien runtime. |
| 15 | Pindahkan setelan log DNS ke `querylog`. |
| 16 | Pindahkan interval statistik dan pertahankan status aktif. |
| 17 | Ubah flag EDNS Client Subnet menjadi struktur. |
| 18 | Ubah flag Safe Search global menjadi struktur per layanan. |
| 19 | Lakukan perubahan Safe Search pada klien tersimpan. |
| 20 | Ubah interval statistik dari hari menjadi durasi. |
| 21 | Pindahkan daftar layanan blokir global ke struktur dengan jadwal. |
| 22 | Lakukan perubahan jadwal layanan blokir pada klien tersimpan. |
| 23 | Gabungkan bind HTTP dan ubah TTL sesi menjadi durasi. |
| 24 | Pindahkan opsi log ke bagian `log`. |
| 25 | Pindahkan opsi profil ke `http.pprof`. |
| 26 | Pindahkan setelan filter dari `dns` ke `filtering`. |
| 27 | Ganti pola ignore root `.` dengan `|.^`. |
| 28 | Gabungkan `all_servers` dan `fastest_addr` menjadi `upstream_mode`. |
| 29 | Bentuk daftar pola aman dari direktori userfilters dan path daftar lokal. |
| 30 | Bentuk `cache_enabled` dari `cache_size`. |
| 31 | Aktifkan rewrite lama secara eksplisit. |
| 32 | Tambahkan TTL jawaban dan umur maksimum cache optimistis. |
| 33 | Bentuk `ignored_enabled` dari daftar ignore yang ada. |
| 34 | Pindahkan izin DoH tanpa TLS dan tambah route DoH. |
| 35 | Terapkan `--no-etc-hosts` lama ke setelan DNS dan sumber klien. |

Bandingkan YAML hasil migrasi sebagai struktur, termasuk tipe, nilai, dan daftar. Untuk dokumen yang sudah berada di versi tujuan, pertahankan byte asli, termasuk komentar. Untuk input yang gagal, bandingkan teks error Go dan pastikan pemanggil masih memiliki body asli. Port Rust perlu membandingkan kedua arah sebelum menandai baris migrasi selesai.
