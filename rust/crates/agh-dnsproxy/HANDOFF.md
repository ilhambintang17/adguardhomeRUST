# agh-dnsproxy

Implementasi dasar `dnsproxy` v0.87.1. Modul mencakup UDP/TCP, cache, route upstream, EDNS Client Subnet, rate limit, DNS64, pending/coalescing, dan seleksi fastest-address. ID upstream berasal dari OS RNG.

## Posisi terakhir

- `Request::custom_upstream` memakai route dan cache per-request; cache custom terisolasi, dapat dinonaktifkan/dikosongkan, dan route tak cocok kembali ke route global. Request private tetap mengikuti perilaku Go.
- Mode parallel mengirim query ke semua kandidat dan memilih jawaban non-SERVFAIL pertama tanpa membatalkan request lain, sesuai Go. Tes menunggu semua stub menerima query sebelum teardown.
- Tes perilaku menambahkan cakupan custom upstream/cache dan sepuluh kasus `ValidatePrivateConfig` dari Go. Kasus `fastest_addr` memakai dua kandidat loopback berbeda dengan TCP port tinggi lokal.
- Harness oracle menutup stub Rust sebelum menjalankan Go; proses Go dibersihkan dengan RAII. Pengikatan pasangan UDP/TCP memakai retry terbatas untuk mengatasi benturan port ephemeral. Perubahan ini hanya menstabilkan setup harness.

## Bukti yang sudah dijalankan

- `go test ./proxy` di modul `github.com/AdguardTeam/dnsproxy@v0.87.1`: 336 test lolos.
- `cargo test -p agh-dnsproxy`: test unit/perilaku dan oracle lolos sebelum perubahan terakhir pada stabilitas harness dan paralel.
- `cargo fmt --check`: lolos setelah perubahan terakhir.
- `AGH_FUZZ_SECS=10 AGH_FUZZ_SEED=2026122601 cargo test -p agh-dnsproxy --test oracle -- --nocapture`: 277 scripts, 0 differences.
- `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-dnsproxy --test oracle -- --nocapture`: 15,865 scripts, 0 differences; random phase 600 s; lulus dalam 601.66 s.

## Belum diverifikasi

- `cargo clippy -p agh-dnsproxy --all-targets -- -D warnings` dan `cargo check -p agh-dnsproxy --target aarch64-unknown-linux-gnu` setelah perubahan terakhir.
- `cargo test --workspace` sesudah perubahan terakhir. Percobaan workspace sebelumnya terhalang tes `agh-sys::services_same_as_go`: rootlesskit gagal membuat UID/GID map (`newuidmap`, `Operation not permitted`); tes tidak dilemahkan atau dilewati.
- Review independen, integrasi dan penggabungan oleh koordinator.
- Benchmark ditahan untuk koordinator dan hanya boleh dijalankan saat tidak ada build/fuzz lain.
