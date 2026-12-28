# Bug Go yang ditiru

| Tempat di Go | Perilaku | Tempat di Rust |
|---|---|---|
| `time.ParseDuration` | Jumlah dua angka 2^63 melimpah ke 0: `-9223372036854775808ns9223372036854775808ns` diterima sebagai `0s` | `agh_base::duration` |
| golibs `timeutil.Duration` | Durasi terkecil dicetak dengan dua tanda minus (`--106751d…`), dan jumlah hari yang terlalu besar menjadi int64 terkecil tanpa error | `agh_base::duration::DayDuration` |
| `idna.ToASCII`, `idna.ToUnicode` | Nilai tetap dikembalikan walau ada error, dan label yang gagal di-encode menjadi teks kosong | `agh_base::idna` |
| golibs `netutil.IsValidIPString` | Tujuh grup IPv6 yang diikuti alamat IPv4 dianggap sah (`1:2:3:4:5:6:7:1.2.3.4`), padahal `netip.ParseAddr` menolaknya | `agh_base::netutil::is_valid_ip_string` |
| golibs `netutil.IsValidMACString` | Alamat 20 byte dengan pemisah titik dianggap sah, padahal `net.ParseMAC` menolaknya | `agh_base::netutil::is_valid_mac_string` |
| `encoding/json` (JSON v2), slice | Array yang lebih pendek hanya memotong panjang slice. Member yang sama di dokumen atau `Decode` berikutnya digabung ke elemen lama di kapasitas sisa, sedangkan `[]` membuang kapasitas itu | `agh_json::GoSlice` |
| `encoding/json`, `UnmarshalTypeError.Error` | Awalan `Go struct field ` dipakai hanya kalau bagian terakhir `Field` bukan angka, apa pun tipe wadahnya (`PP.Ts.2.Y` memakainya, `.2` tidak) | `agh_json::Error` |
| `encoding/json`, escape `\u` rusak | Potongan yang dikutip dalam pesan bergantung pada cara pembaca memecah masukan | `agh_json::Decoder` |
| `netip.Addr`, `AddrPort`, `Prefix`, `UnmarshalText` | Nilai lama diganti nilai nol walau parsing gagal | `agh_json` (`base_types`) |
| `time.Parse` dengan `RFC3339` | Diterima: jam satu digit, koma sebelum pecahan detik, offset jam 24 dan menit 60 | `agh_json::Time::parse_rfc3339` |
| `aghhttp.JSONDuration`, `JSONTime` | Angka milidetik yang tidak muat di int64 nanodetik menjadi int64 terkecil (konversi float di x86-64) | `agh_json::JsonDuration`, `JsonTime` |
| `aghhttp.JSONTime`, `Time.UnixNano` | Di luar tahun 1678 sampai 2262, termasuk waktu nol, hasilnya melimpah | `agh_json::Time::unix_nanos` |
| `time.LoadLocation` | Berkas rusak di `ZONEINFO` tidak dilaporkan (`err` tertutup variabel dalam): hasilnya database sistem atau `unknown time zone` | `agh_json::Location::load` |
| `time`, pembaca TZif | Berkas versi 4 ditolak | `agh_json::Location` |
| lumberjack `timeFromName` | Waktu di nama cadangan log dibaca sebagai UTC walau ditulis dalam waktu lokal (`local_time`), sehingga umur cadangan bergeser sebesar offset zona | `agh_os::log::RotatingFile` |
| golibs `netutil/arp`, `/proc/net/arp` | Baris beralamat `0.0.0.0` dicatat sebagai gagal dibaca dengan `err` bernilai nil | `agh_os::arpdb` |
| `bluele/gcache` `Set` | Menimpa nilai tidak mengganti waktu kedaluwarsa entri lama | `agh_os::cache::LruCache` |
| golibs `slogutil.AdGuardLegacyHandler` | Spasi tertinggal di akhir baris bila atribut yang dihitung tidak ditampilkan (kunci prefix ganda atau kunci yang dipakai `slog`) | `agh_os::log` |
| `internal/home/log.go` | Komentar menyebut log bawaan ke stdout, padahal paket `log` menulis ke stderr | `agh_os::log` |
| `aghos.OSWatcher` | Nama disimpan apa adanya tetapi event memakai direktori yang dibersihkan, sehingga berkas yang ditambahkan sebagai `./x`, `d//x`, atau `x` (relatif tanpa direktori) tidak pernah memicu event. Sama untuk berkas langsung di bawah `/` | `agh_os::watcher` |
| golibs `stringutil.ContainsFold` | Lipatan huruf rune pertama hanya dicoba sekali: huruf ketiga dalam satu lipatan (K, k, tanda Kelvin; S, s, `ſ`) tidak dicari sebagai awal kecocokan. Potongan yang dibandingkan sepanjang byte `substr`, jadi huruf yang lipatannya beda panjang tidak cocok di tengah teks | `agh_base::stringutil::contains_fold` |
| golibs `hostsfile.DefaultStorage.Add` | Record tanpa nama tetap membuat entri kosong untuk alamatnya, sehingga ikut terlihat di `RangeNames` dan `Equal` | `agh_base::hostsfile::DefaultStorage::add` |
| miekg/dns `IsFqdn` | Garis miring terbalik sebelum titik akhir dihitung dari awal rune terakhir yang bukan garis miring, jadi huruf non-ASCII menggeser hitungan | `agh_dnsmsg::is_fqdn` |
| miekg/dns `dddToByte` | Escape `\DDD` di atas 255 melimpah sebagai byte (`\256` menjadi 0) | `agh_dnsmsg` `name::ddd_to_byte` |
| miekg/dns `NSEC3.len` | Panjang record dihitung dua oktet lebih besar daripada yang ditulis | `agh_dnsmsg` `rdata` (`wire_len`) |
| miekg/dns `EDNS0_TCP_KEEPALIVE.String` | `timeout * 100` dihitung dalam uint16 sehingga melimpah | `agh_dnsmsg::Edns0` |
| miekg/dns `Msg.Truncate` | Kalau OPT lebih besar daripada ukuran minta, sisa ukuran menjadi negatif dan semua record dibuang | `agh_dnsmsg::Msg::truncate` |
| `encoding/gob` (decoder) | Pembaca elemen `[]countPair` dibuat dari field pertama yang memakainya, lalu dipakai untuk semua field lain walau aliran memberi tipe berbeda untuk field itu | `agh_bbolt::gob` |
| golibs `netutil.PreferIPv4`, `PreferIPv6` | Dari dua alamat tidak sah, yang pertama selalu dianggap lebih besar, jadi ini bukan urutan total | `agh_base::netutil::prefer_ipv4` |
| `strconv.ParseFloat` | Eksponen desimal berhenti dihitung di 10000, sehingga angka dengan mantisa sangat panjang bernilai salah (`0.` + 100000 nol + `1e100001` menjadi 0) | `agh_base::strconv::parse_float` |
| `ossvc.manager.restart`, `start`, `stop` | Di System V, kalau perintah gagal tetapi skrip init.d berhasil, error pertama tetap dikembalikan | `agh_sys::ossvc::Manager` |
| `ossvc` skrip System V, OpenWrt, rcS, procd | Argumen masuk `cmd="..."` di antara kutip yang saling menutup: `$()` dan backtick di argumen dijalankan shell sebagai root, dan argumen berspasi dijalankan sebagai perintah lain | `agh_sys::ossvc` |
| `ossvc` skrip System V, rcS | Direktori kerja masuk `cd '...'` tanpa escape: kutip tunggal di namanya keluar dari kutip dan sisanya dijalankan sebagai root | `agh_sys::ossvc` |
| `ossvc` skrip System V, OpenWrt, rcS, upstart | Path binary tidak di-escape: path berspasi terpecah saat `$cmd` atau `exec` dijalankan | `agh_sys::ossvc` |
| `kardianos/service` skrip OpenRC | `command=` memakai `\x20` untuk spasi, yang di shell menjadi teks `x20`, sehingga path berspasi salah. Argumen masuk `command_args="..."` tanpa escape, jadi `$()` dan backtick dijalankan | `agh_sys::ossvc` |
| `ossvc.manager.reload` | Berkas PID rusak tidak ditolak: kernel memakai 32 bit bawah, jadi `4294967295` menjadi `-1` (`SIGHUP` ke semua proses) dan `4294967296` menjadi `0` (grup proses sendiri). Angka negatif selain `-1` mengirim ke grup proses | `agh_sys::ossvc::Manager::reload` |
| `permcheck` `Migrate` | `chmod` mengikuti symlink, sehingga link di direktori data mengubah izin berkas tujuannya | `agh_sys::permcheck` |
| `kardianos/service` `run` | stderr di-pipe tetapi tidak dibaca: perintah yang menulis lebih dari isi buffer pipe ke stderr macet selamanya | `agh_sys::ossvc::HostRunner` |
| `internal/configmigrate` `migrateTo20` dan migrasi lain | Nilai `null` pada objek (misalnya `statistics:`) membuat program panik `assignment to entry in nil map` saat upgrade skema | `agh_config::migrate` mengembalikan error `panic: assignment to entry in nil map`; berkas tidak diubah |
| `internal/configmigrate` `migrateTo5` | Kata sandi lama lebih dari 72 byte menggagalkan upgrade | `agh_config::migrate` |
| go.yaml.in/yaml/v4, `<<` sebagai nilai | Kunci merge yang dipakai sebagai nilai diterima sebagai teks untuk string, dan diabaikan tanpa error untuk tipe lain | `agh_config::yaml` |
| `aghnet` `ifaceSetStaticIP` (Linux) | Berkas ditulis ke path relatif `etc/dhcpcd.conf` terhadap direktori kerja, bukan di bawah `/`, padahal dibaca dari `/` | `agh_net::staticip::set_static_ip` |
| `aghuser.DefaultSessionStorage` | Kunci record sesi yang lebih pendek dari 16 byte membuat panic saat memuat. Di Rust menjadi error dengan teks panic itu, tidak panic | `agh_user` `session` |
| `aghtls` / `crypto/x509` `buildChains` | Kalau tidak ada rantai, error cek validitas kandidat terakhir dikembalikan tanpa bungkus `unknown authority`, sedangkan error tanda tangan dibungkus | `agh_net::tls::verify` |

## Perilaku Go yang tidak ditiru

| Tempat di Go | Perilaku | Perilaku Rust |
|---|---|---|
| go.yaml.in/yaml/v4 `isBOM` | Fungsi memeriksa awal buffer, bukan posisi yang diminta. U+FEFF di tengah dokumen yang kebetulan jatuh di awal buffer membuat satu karakter di awal baris-baris berikutnya hilang | U+FEFF di tengah dokumen adalah karakter biasa (BOM kedua di awal berkas tetap ditiru) |
| go.yaml.in/yaml/v4, `!!binary` | String Go menyimpan byte apa pun | Nilai string yang bukan UTF-8 ditolak: `string is not valid UTF-8` |
| go.yaml.in/yaml/v4, kunci duplikat | Melaporkan semua pasangan duplikat; 60 baris dengan kunci sama menghasilkan 93.301 byte laporan | Setelah 1000 laporan, key berikutnya hanya dilaporkan sekali (54.558 byte pada fixture yang sama) untuk menjaga pertumbuhan memori linear; lokasi `agh_config::yaml` |
| go.yaml.in/yaml/v4, urutan map bertimestamp/NaN | Urutan iterasi Go tidak ditentukan dan berubah antar-run | Oracle menerima hanya urutan yang teramati dari Go; fixture tidak mengklaim urutan tunggal universal |
| go.yaml.in/yaml/v4, nesting ekstrem | Go dapat menghabiskan sekitar 1 GiB stack dan mati saat dokumen terlalu dalam | Rust mengembalikan `exceeded max depth` alih-alih crash proses pada batas yang sama |
