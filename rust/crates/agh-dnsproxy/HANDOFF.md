# agh-dnsproxy

Port dasar `dnsproxy` v0.87.1. Working tree disimpan saat pengguna meminta stop.

- `src/lib.rs` mendefinisikan `Proxy`, `Config`, `Handler`, `Request`, `Resolution`, dan `UpstreamMode`. Lihat juga `PlainUpstream`, `Routes`, dan `Listeners`.
- Modul mencakup UDP/TCP, cache, route upstream, EDNS Client Subnet, rate limit, dan seleksi fastest-address. Penulis memakai `getrandom = "=0.4.4"` untuk ID upstream.
- Penulis melaporkan tes awal sempat gagal dengan impor belum terdefinisi. Laporan berikutnya mencatat 173 skrip dan sekitar 4.000 query Go/Rust dengan 0 beda pada revisi antara. Bukti itu belum diulang setelah perubahan terakhir.
- Jalankan `cargo test -p agh-dnsproxy --test oracle -- --nocapture` dan `cargo test -p agh-dnsproxy --test behaviour` dari `rust/`. Verifikasi route, ECS, pending, rate limit, DNS64, cache, UDP source address, ID, dan fastest-address. Lanjutkan fuzz 600 s, gate build, benchmark dan review.
- Probe fastest-address pada tes harus lokal dan port tinggi. Harness aplikasi `143119c0` mencakup dua upstream dengan satu kandidat yang layak.
