# Bug Go yang ditiru

| Tempat di Go | Perilaku | Tempat di Rust |
|---|---|---|
| `time.ParseDuration` | Jumlah dua angka 2^63 melimpah ke 0: `-9223372036854775808ns9223372036854775808ns` diterima sebagai `0s` | `agh_base::duration` |
| golibs `timeutil.Duration` | Durasi terkecil dicetak dengan dua tanda minus (`--106751d…`), dan jumlah hari yang terlalu besar menjadi int64 terkecil tanpa error | `agh_base::duration::DayDuration` |
| `idna.ToASCII`, `idna.ToUnicode` | Nilai tetap dikembalikan walau ada error, dan label yang gagal di-encode menjadi teks kosong | `agh_base::idna` |
| golibs `netutil.IsValidIPString` | Tujuh grup IPv6 yang diikuti alamat IPv4 dianggap sah (`1:2:3:4:5:6:7:1.2.3.4`), padahal `netip.ParseAddr` menolaknya | `agh_base::netutil::is_valid_ip_string` |
| golibs `netutil.IsValidMACString` | Alamat 20 byte dengan pemisah titik dianggap sah, padahal `net.ParseMAC` menolaknya | `agh_base::netutil::is_valid_mac_string` |
| golibs `stringutil.ContainsFold` | Lipatan huruf rune pertama hanya dicoba sekali: huruf ketiga dalam satu lipatan (K, k, tanda Kelvin; S, s, `ſ`) tidak dicari sebagai awal kecocokan. Potongan yang dibandingkan sepanjang byte `substr`, jadi huruf yang lipatannya beda panjang tidak cocok di tengah teks | `agh_base::stringutil::contains_fold` |
| golibs `hostsfile.DefaultStorage.Add` | Record tanpa nama tetap membuat entri kosong untuk alamatnya, sehingga ikut terlihat di `RangeNames` dan `Equal` | `agh_base::hostsfile::DefaultStorage::add` |
| miekg/dns `IsFqdn` | Garis miring terbalik sebelum titik akhir dihitung dari awal rune terakhir yang bukan garis miring, jadi huruf non-ASCII menggeser hitungan | `agh_dnsmsg::is_fqdn` |
| miekg/dns `dddToByte` | Escape `\DDD` di atas 255 melimpah sebagai byte (`\256` menjadi 0) | `agh_dnsmsg` `name::ddd_to_byte` |
| miekg/dns `NSEC3.len` | Panjang record dihitung dua oktet lebih besar daripada yang ditulis | `agh_dnsmsg` `rdata` (`wire_len`) |
| miekg/dns `EDNS0_TCP_KEEPALIVE.String` | `timeout * 100` dihitung dalam uint16 sehingga melimpah | `agh_dnsmsg::Edns0` |
| miekg/dns `Msg.Truncate` | Kalau OPT lebih besar daripada ukuran minta, sisa ukuran menjadi negatif dan semua record dibuang | `agh_dnsmsg::Msg::truncate` |
