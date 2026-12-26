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
| golibs `netutil.PreferIPv4`, `PreferIPv6` | Dari dua alamat tidak sah, yang pertama selalu dianggap lebih besar, jadi ini bukan urutan total | `agh_base::netutil::prefer_ipv4` |
| `strconv.ParseFloat` | Eksponen desimal berhenti dihitung di 10000, sehingga angka dengan mantisa sangat panjang bernilai salah (`0.` + 100000 nol + `1e100001` menjadi 0) | `agh_base::strconv::parse_float` |
