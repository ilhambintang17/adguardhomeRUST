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

Pemetaan test Go ke oracle per test ada di [GO-TEST-MAP.md](../oracle/config/GO-TEST-MAP.md). Pemetaan itu membedakan kasus yang sudah dipetakan, yang masih parsial, yang tidak berlaku untuk scope 4, dan yang belum bisa dipanggil lewat API oracle.

| `op` | Field | Hasil |
|---|---|---|
| `migrate` | `body`, `target`, `data_dir`, `legacy_no_etc_hosts`, `legacy_files` | YAML base64, `upgraded`, dan daftar file dummy yang tersisa. `data_dir` dipakai sebagai pola keluaran v29. |
| `addr_port` | `body`, `default_port` | Alamat beserta port atau error Go. |
| `subnet` | `body` | Prefix Go, termasuk bit host yang masih ada di input. |
| `ignore` | `values`, `hosts`, `enabled` | Daftar boolean mengikuti urutan `hosts`. |
| `ciphers` | `values` | ID cipher berurutan. Masukan `null` menghasilkan `null`, dan masukan `[]` menghasilkan `[]`. |
| `login` | `body` | Teks login atau error Go. |
| `validate` | `body`, `section` | `true` pada sukses atau error YAML/validasi persis dari Go. `doh` memvalidasi route DoH langsung, selain blok `http`. |
| `bootstrap` | `values` | Daftar resolver bootstrap ternormalisasi lewat `aghnet.ParseBootstraps` atau error Go. |
| `sessions` | `values` (daftar login valid), `db_file`, `session_steps` | Eksekusi `new`/`find`/`delete` pada `sessions.db` (`aghuser.DefaultSessionStorage`) dan kembalikan `db_file` base64. Kasus tetap mencakup buka ulang, hapus, dan sesi yang kedaluwarsa saat dicari. |
| `user_db` | — | Kasus tetap `aghuser.DefaultDB`: login ganda, lookup UUID/login, password benar/salah, dan urutan `All`. |
| `tls_reload` | `tls_reload` (`cert1`/`key1`/`cert2`/`key2`) | Uji `aghtls.DefaultManager` memuat awal & reload berkas sertifikat saat event watcher masuk. |
| `tls_validate` | `cert`, `key`, `root`, `server_name` | Uji sertifikat rusak, key rusak, fixture sertifikat RSA valid tetapi tidak dipercaya, dan pasangan trusted tanpa IP SAN melalui `aghtls.LoadTLSConfig`; hasil status mencakup subject/issuer, tanggal, chain, pasangan, dan warning. |
| `aghnet_local` | — | Kasus tetap untuk gateway stub, broadcast, port TCP/UDP loopback, address-in-use, serialisasi interface, fake interface IPv4/IPv6, hostname, IPMut, dan filter comment. |
| `hosts_local` | — | Kasus tetap `fstest.MapFS` untuk konstruksi, pola file/direktori yang terlihat lewat snapshot, watcher error, serta refresh dari event lokal. |

`section` menerima `configmgr`, `clients`, `dhcp`, `dns`, `filtering`, `filter`, `http`, `doh`, `log`, `os`, `querylog`, `statistics`, `tls`, dan `users`. `TestDirectMigrationsTo35` memakai fixture `v1..v35`: `v1/input.yml` adalah schema 0, dan `v35/input.yml` adalah schema 34. Setiap migrasi langsung ke schema 35 dibandingkan dengan hasil migrasi bertahap dari input yang sama. Perbandingan YAML mengabaikan salt bcrypt acak hanya setelah memverifikasi kedua hash terhadap password fixture `testpassword`.

Untuk input schema 5 dengan target 4, Go mengembalikan `unknown current schema version 5`: `validateVersion` memeriksa `current > target` sebelum cabang `target < current`. Oracle mempertahankan teks Go ini.

## Transisi skema

Setiap baris memakai fixture Go asli di `internal/configmigrate/testdata/TestMigrateConfig_Migrate/vN`. `TestMigrations` membaca fixture langsung dan menguji JSONL sekaligus. Uji v5 memverifikasi hash memakai kata sandi sintetis fixture. Uji v29 mengganti placeholder path pada salinan dalam memori seperti tes Go. `TestDirectMigrationsTo35` juga membandingkan payload langsung dan bertahap untuk fixture schema 0 sampai 34. `TestSchema35WithoutLegacyNoEtcHosts` mengikuti `TestMigrateConfig_Migrate_v35NoChange`: dengan opsi lama nonaktif, migrasi v34→v35 hanya mengubah nomor skema.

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

## Bukti yang belum tersedia

- `home.configFilePath` bersifat unexported dan oracle tidak dapat memanggilnya melalui API `home` yang diekspor. Jangan menyalin implementasinya ke oracle; test path ini tetap belum punya kasus oracle.
- `TestInterfaceByIP` bergantung pada `net.Interfaces` dan `Interface.Addrs`, tanpa seam injeksi Go; `TestCollectAllIfacesAddrs` hanya bisa menyuntik `netInterfaceAddrs` dari package internal; dan Linux `TestHasStaticIP` hanya bisa mengganti `rootDirFS` dari package internal. Kasus tersebut tetap tidak punya oracle fixture deterministik pada batas edit ini.
- `TestHostsContainer_PathsToPatterns` memakai `pathsToPatterns` yang unexported. `hosts_local` menguji dampak keenam pola pada data `MapFS` lewat API publik `NewHostsContainer`, tetapi tidak mengklaim keluaran string internal seperti `dir/*` sebagai nilai oracle langsung.
- Test API HTTP di `internal/home` adalah scope 12; test package tetap dijalankan, tetapi tidak dihitung sebagai parity scope 4.
- Bukti ini hanya Go oracle. Belum ada crate Rust config pada worktree ini, sehingga belum membuktikan Rust parity, cross-read/write config atau `sessions.db`, fuzz, atau cross-platform behavior.
