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

## Log: kapan baris sampai ke output
- `Level::Error` ditulis sebelum pemanggilan kembali. Di thread runtime tunggu maksimal 100 ms, lalu baris tetap di antrean.
- Antrean penuh (1 MiB): tidak ada baris yang dibuang, pemanggil menunggu (ADR-020). Maksimal 384 thread runtime menunggu sekaligus; selebihnya, dan runtime current-thread, menambah antrean melewati batas tanpa menunggu.
- Ukuran (release, ke berkas, 1 juta baris beruntun): thread 1,37 s, satu task 1,29 s, delapan task 1,43 s, 0 hilang. Versi yang membuang: task 0,89 s dengan 38% hilang.
- Output macet: sampai 384 thread tambahan dari blocking pool, dan `Drop` runtime menunggu output.
- Jangan log di dalam `LocalSet` (panic bila harus menunggu).
- Baris di bawah Error yang masih antre hilang bila proses di-kill, abort, atau OOM.
- `main` (belum ada) harus memegang `Logger::flush_guard()`; `Logger::exit` sebagai ganti `process::exit`.
