# agh-dnsproxy

Implementasi dasar `dnsproxy` v0.87.1. Modul mencakup UDP/TCP, cache, route upstream, EDNS Client Subnet, rate limit, DNS64, pending/coalescing, dan seleksi fastest-address. ID upstream berasal dari OS RNG.

## Posisi terakhir

- `Request::custom_upstream` memakai route dan cache per-request; cache custom terisolasi, dapat dinonaktifkan/dikosongkan, dan route tak cocok kembali ke route global. Request private tetap mengikuti perilaku Go.
- Mode parallel mengirim query ke semua kandidat dan memilih jawaban non-SERVFAIL pertama tanpa membatalkan request lain, sesuai Go. Tes menunggu semua stub menerima query sebelum teardown.
- Tes perilaku menambahkan cakupan custom upstream/cache dan sepuluh kasus `ValidatePrivateConfig` dari Go. Kasus `fastest_addr` memakai dua kandidat loopback berbeda dengan TCP port tinggi lokal.
- Harness oracle menutup stub Rust sebelum menjalankan Go; proses Go dibersihkan dengan RAII. Pengikatan pasangan UDP/TCP memakai retry terbatas untuk mengatasi benturan port ephemeral. Untuk `UpstreamModeParallel`, oracle Go menunggu bounded sampai kedua stub mencatat semua query sebelum mengambil counter; Go memang meluncurkan semua upstream serentak tetapi dapat mengembalikan jawaban cepat sebelum handler upstream lambat dijadwalkan.

## Bukti yang sudah dijalankan

- `go test ./proxy` di modul `github.com/AdguardTeam/dnsproxy@v0.87.1`: 336 test lolos.
- `cargo fmt --check`: lolos setelah perubahan Rust; `gofmt -d rust/oracle/dnsproxy/main.go` bersih setelah perubahan oracle Go.
- `cargo clippy --workspace --all-targets -- -D warnings`: lolos. Dua `expect()` pada oracle test diganti dengan pemeriksaan gagal-fast eksplisit untuk mematuhi lint workspace.
- `cargo test -p agh-dnsproxy --all-targets`: 10 tes perilaku dan 1 oracle lolos sebelum barrier Go. Sesudah barrier, `cargo test --workspace` menjalankan dan meloloskan kembali seluruh tes `agh-dnsproxy`; test oracle terisolasi juga PASS: 92 scripts, 0 differences, seed `1740982397065458011`, random phase 3 s.
- `cargo check --workspace --target aarch64-unknown-linux-gnu`: lolos.
- `AGH_FUZZ_SECS=10 AGH_FUZZ_SEED=2026122601 cargo test -p agh-dnsproxy --test oracle -- --nocapture`: 277 scripts, 0 differences.
- `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-dnsproxy --test oracle -- --nocapture`: 15,865 scripts, 0 differences; random phase 600 s; lulus dalam 601.66 s.
- `cargo test --workspace` mencapai semua tes `agh-dnsproxy`, yang lolos setelah barrier. Workspace kemudian berhenti pada `agh-sys::services_same_as_go`: rootlesskit gagal membuat UID/GID map (`newuidmap`, `write to uid_map failed: Operation not permitted`). Tes tidak dilewati atau dilonggarkan.

## Belum diverifikasi

- `cargo test --workspace` penuh belum PASS karena blocker namespace di atas. Menunggu lingkungan yang mengizinkan `rootlesskit unshare -nm` untuk membuktikan tes itu.
- Review independen DNS proxy oleh agen lain, integrasi dan penggabungan oleh koordinator.
- Benchmark ditahan untuk koordinator dan hanya boleh dijalankan saat tidak ada build/fuzz lain.
