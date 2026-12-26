# agh-dnsproxy

Port dasar `dnsproxy` v0.87.1. Working tree disimpan saat pengguna meminta stop.

- `src/lib.rs` mendefinisikan `Proxy`, `Config`, `Handler`, `Request`, `Resolution`, dan `UpstreamMode`. Lihat juga `PlainUpstream`, `Routes`, dan `Listeners`.
- Modul mencakup UDP/TCP, cache, route upstream, EDNS Client Subnet, rate limit, dan seleksi fastest-address. Penulis memakai `getrandom = "=0.4.4"` untuk ID upstream.
## Posisi saat stop (2026-12-27 WIB)

- Perbaikan argumen format di `tests/oracle.rs` membuat `plain_proxy_go` sempat lolos (`92 scripts, 0 differences, random phase 3s`).
- Dihentikan **di tengah edit** saat menambahkan `Routes::{is_empty, validate, validate_private}`, pencocokan unqualified domain di `src/route.rs`, perubahan `Recent::add` di `src/fastest.rs`, opsi tambahan `oracle.rs` (`allowlisted`, `ecs`, `dnssec`, `upstream_case`, `concurrent`), serta `Request::custom_upstream`.
- **PERHATIAN — WIP ini belum mengompilasi (`error[E0560]`):** `src/server.rs:167,321` dan `tests/behaviour.rs:67` sudah mengisi `custom_upstream: None`, tetapi field `custom_upstream` belum ditambahkan ke definisi `pub struct Request` di `src/lib.rs` (dan cek import/visibilitas `agh_base::netutil::{SubnetSet, extract_reversed_addr}` di `src/route.rs`).
- Langkah lanjut: tuntaskan definisi `Request::custom_upstream` & `route::Routes::validate_private`, jalankan ulang `cargo test -p agh-dnsproxy --test oracle -- --nocapture` dan `cargo test -p agh-dnsproxy --test behaviour` dari `rust/`, verifikasi EDNS, DNS64, pending coalescing, 3 mode upstream (termasuk multi-kandidat `fastest_addr` pada port TCP tinggi lokal), fallback, UDP source IP, ID acak OS, lanjutkan `AGH_FUZZ_SECS=600`, gate `fmt`/`clippy`/`workspace`/`aarch64`, benchmark solo, dan review independen.
- Probe fastest-address pada tes harus lokal dan port tinggi. Harness aplikasi `143119c0` mencakup dua upstream dengan satu kandidat yang layak.
