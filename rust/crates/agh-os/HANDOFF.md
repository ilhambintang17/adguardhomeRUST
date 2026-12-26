# Handoff agh-os (branch `s1-os`)

Aturan: `rust/AGENTS.md`. Crate selesai: port, oracle diferensial, dan tes Go.

## Tes
- `tests/oracle.rs`: beda dengan Go (`rust/oracle/os`). Fuzz: `AGH_FUZZ_SECS=600`.
- `tests/go.rs`: port tes Go (walker dan `ps` dari `aghos`, `aghrenameio`, `arpdb`, `rdns`, `bytecache`, `LimitedReader`, `netutil/arp`, `executil`) serta tes watcher.
- Unit test di `src/`: `checkFile`, pemotongan keluaran perintah, `TestIsOpenWrt`, syslog lewat socket unix sementara.

## Tes Go yang tidak di-port atau diubah
- `bytecache.TestEmpty`, `OnDelete`: `Empty` dan callback tidak dipakai di `internal/`, `dnsproxy`, atau `urlfilter`. Eviksi diperiksa lewat `get`.
- `golibs/cache` `TestCache`, `TestParallel`: paket itu tidak digantikan crate ini.
- `arp.TestStatic_Table`: `arp.NewStatic` hanya dipakai tes.
- `ps` `scanner_fail`: port menerima slice, jadi kegagalan baca diganti baris terlalu panjang.
- `LimitedReader` `eof`: `io.EOF` menjadi baca 0 byte.
- `TestSystemCommand_Shutdown`: pembatalan = drop future, jadi tidak ada exit code. Tes memeriksa proses mati dan exit code proses yang di-kill.
- Berkas `_windows`, `_bsd`, `_openbsd`: di luar lingkup (ADR-010).

## API yang berubah
- `rdns::Exchanger::exchange` mengembalikan `(String, Duration, Option<Error>)`, karena Go tetap memakai `host` dan `ttl` saat error.
