# Bug Go yang ditiru

| Tempat di Go | Perilaku | Tempat di Rust |
|---|---|---|
| `time.ParseDuration` | Jumlah dua angka 2^63 melimpah ke 0: `-9223372036854775808ns9223372036854775808ns` diterima sebagai `0s` | `agh_base::duration` |
| golibs `timeutil.Duration` | Durasi terkecil dicetak dengan dua tanda minus (`--106751d…`), dan jumlah hari yang terlalu besar menjadi int64 terkecil tanpa error | `agh_base::duration::DayDuration` |
| `idna.ToASCII`, `idna.ToUnicode` | Nilai tetap dikembalikan walau ada error, dan label yang gagal di-encode menjadi teks kosong | `agh_base::idna` |
| golibs `netutil.IsValidIPString` | Tujuh grup IPv6 yang diikuti alamat IPv4 dianggap sah (`1:2:3:4:5:6:7:1.2.3.4`), padahal `netip.ParseAddr` menolaknya | `agh_base::netutil::is_valid_ip_string` |
| golibs `netutil.IsValidMACString` | Alamat 20 byte dengan pemisah titik dianggap sah, padahal `net.ParseMAC` menolaknya | `agh_base::netutil::is_valid_mac_string` |
| lumberjack `timeFromName` | Waktu di nama cadangan log dibaca sebagai UTC walau ditulis dalam waktu lokal (`local_time`), sehingga umur cadangan bergeser sebesar offset zona | `agh_os::log::RotatingFile` |
| golibs `netutil/arp`, `/proc/net/arp` | Baris beralamat `0.0.0.0` dicatat sebagai gagal dibaca dengan `err` bernilai nil | `agh_os::arpdb` |
| `bluele/gcache` `Set` | Menimpa nilai tidak mengganti waktu kedaluwarsa entri lama | `agh_os::cache::LruCache` |
| golibs `slogutil.AdGuardLegacyHandler` | Spasi tertinggal di akhir baris bila atribut yang dihitung tidak ditampilkan (kunci prefix ganda atau kunci yang dipakai `slog`) | `agh_os::log` |
| `internal/home/log.go` | Komentar menyebut log bawaan ke stdout, padahal paket `log` menulis ke stderr | `agh_os::log` |
| `ossvc.manager.restart`, `start`, `stop` | Di System V, kalau perintah gagal tetapi skrip init.d berhasil, error pertama tetap dikembalikan | `agh_sys::ossvc::Manager` |
| `ossvc.manager.reload` | Berkas PID berisi angka negatif selain -1 mengirim `SIGHUP` ke grup proses | `agh_sys::ossvc::Manager::reload` |
| `kardianos/service` skrip OpenRC | Argumen masuk `command_args` tanpa tanda kutip atau escape | `agh_sys::ossvc` |
| `ossvc` skrip System V, OpenWrt, rcS | `cmd="..."` berisi argumen bertanda kutip, sehingga argumen berspasi dijalankan sebagai perintah lain | `agh_sys::ossvc` |
