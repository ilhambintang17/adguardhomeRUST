# agh-dnsproxy

Implementasi dasar `dnsproxy` v0.87.1. Modul mencakup UDP/TCP, cache, route upstream, EDNS Client Subnet, rate limit, DNS64, pending/coalescing, dan seleksi fastest-address. ID upstream berasal dari OS RNG.

## Posisi terakhir

- `Request::custom_upstream` memakai route dan cache per-request; cache custom terisolasi, dapat dinonaktifkan/dikosongkan, dan route tak cocok kembali ke route global. Request private tetap mengikuti perilaku Go.
- Mode parallel mengirim query ke semua kandidat dan memilih jawaban non-SERVFAIL pertama tanpa membatalkan request lain, sesuai Go. Tes menunggu semua stub menerima query sebelum teardown.
- Tes perilaku menambahkan cakupan custom upstream/cache dan sepuluh kasus `ValidatePrivateConfig` dari Go. Kasus `fastest_addr` memakai dua kandidat loopback berbeda dengan TCP port tinggi lokal.
- Harness oracle menutup stub Rust sebelum menjalankan Go; proses Go dibersihkan dengan RAII. Pengikatan pasangan UDP/TCP memakai retry terbatas untuk mengatasi benturan port ephemeral. Untuk `UpstreamModeParallel`, oracle Go menunggu bounded sampai kedua stub mencatat semua query sebelum mengambil counter; Go memang meluncurkan semua upstream serentak tetapi dapat mengembalikan jawaban cepat sebelum handler upstream lambat dijadwalkan.
- Temuan coverage P2 DNS64 ditangani dengan fixed Go-parity scripts untuk SOA TTL, CNAME chain synthesis, filtering AAAA di prefix DNS64, dan PTR local/global. Pemetaan test Go ke kasus Rust ada di [GO-TEST-MAP.md](GO-TEST-MAP.md). Perubahan ini menambah kasus uji saja; core DNS64 tidak diubah.

## Scope 5: encrypted DNS transports (A3)

- Implemented DoT, DoH HTTP/1.1 and HTTP/2, DoH3, DoQ, and DNSCrypt upstream/server coverage. DoH H1/H2/H3 sends GET with an unpadded base64url `dns` parameter and DNS ID 0; DoT negotiates ALPN `dot`; DoQ uses DNS ID 0. `DohRaceUpstream` races HTTP/3 against automatic H2/H1 and returns the first successful result.
- `upstream_from_stamp` follows Go stamp routing: the stamp server address is the bootstrap IP, the provider remains the TLS name/authority, and transport default ports are used. Plain stamps retain their explicit address/port. The new Go-oracle mode compares valid local addresses and all five stamp protocols.
- After those scope 5 changes, `cargo test -p agh-dnsproxy --all-targets` passed: 2 unit, 10 behavior, 2 Go-oracle, and 16 transport tests. It required local-loopback and Go build-cache access. `upstream_address_parser_matches_go` passed valid local scheme/stamp cases plus unknown-scheme, empty-port, and out-of-range-port error parity.
- QUIC clients enable rustls early data, and the shared DoQ/DoH3 listener TLS config accepts early data. `src/upstream_quic.rs::tests::quic_upstreams_accept_resumed_0rtt` warms both session caches, forces fresh connections, and asserts the resumed DoQ and H3 early-data acceptance futures resolve to `true`; its targeted run passed 1/1 after the change.
- After the final 0-RTT source change, `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122606 cargo test -p agh-dnsproxy --test oracle -- --nocapture` passed 15,288 scripts with 0 differences; the random phase took 600 seconds and the suite 601.67 seconds.
- After the 0-RTT change, `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` passed. `cargo test -p agh-dnsproxy --all-targets` passed 31 tests (3 unit, 10 behavior, 2 oracle, 16 transport). `cargo test --workspace` passed preceding crates and stopped at `agh-sys::services_same_as_go`: rootlesskit could not map UID/GID (`newuidmap` write to `uid_map` denied); no namespace test was skipped. The AArch64 check remains blocked because `aarch64-linux-gnu-gcc` is unavailable.
- Remaining scope 5 gaps: tests do not assert latency-based DoH race winner selection; invalid address error strings beyond the tested cases and configurable custom bootstrap are not at Go parity yet.

## Bukti yang sudah dijalankan

- `go test ./proxy` di modul `github.com/AdguardTeam/dnsproxy@v0.87.1`: 336 test lolos.
- `cargo fmt --check`: lolos setelah perubahan Rust; `gofmt -d rust/oracle/dnsproxy/main.go` bersih setelah perubahan oracle Go.
- `cargo clippy --workspace --all-targets -- -D warnings`: lolos. Dua `expect()` pada oracle test diganti dengan pemeriksaan gagal-fast eksplisit untuk mematuhi lint workspace.
- `cargo test -p agh-dnsproxy --all-targets`: 10 tes perilaku dan 1 oracle lolos sebelum barrier Go. Sesudah barrier, `cargo test --workspace` menjalankan dan meloloskan kembali seluruh tes `agh-dnsproxy`; test oracle terisolasi juga PASS: 92 scripts, 0 differences, seed `1740982397065458011`, random phase 3 s.
- `cargo check --workspace --target aarch64-unknown-linux-gnu`: lolos.
- `AGH_FUZZ_SECS=10 AGH_FUZZ_SEED=2026122601 cargo test -p agh-dnsproxy --test oracle -- --nocapture`: 277 scripts, 0 differences.
- Sebelum P2 DNS64 scripts: `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 cargo test -p agh-dnsproxy --test oracle -- --nocapture`: 15,865 scripts, 0 differences; random phase 600 s; lulus dalam 601.66 s.
- P2 fixed scripts: dari `rust/`, `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s3-dnsproxy/rust/target/dnsproxy-p2-tmp AGH_FUZZ_SECS=0 AGH_FUZZ_SEED=2026122601 rtk cargo test -p agh-dnsproxy --test oracle -- --nocapture` — 1 passed, 1 suite, 1.76 s; random phase mati, fixed scripts semua membandingkan full wire reply dan counter dengan Go.
- Sesudah P2 scripts, raw rerun: dari `rust/`, `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s3-dnsproxy/rust/target/dnsproxy-p2-tmp AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122601 rtk proxy cargo test -p agh-dnsproxy --test oracle -- --nocapture` — 15,930 scripts, 0 differences, seed `2026122601`, random phase 600 s; 1 passed, total 601.64 s.
- Setelah P2 scripts: `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s3-dnsproxy/rust/target/dnsproxy-p2-tmp rtk cargo test -p agh-dnsproxy --all-targets` — 11 passed, 3 suites, 6.74 s (10 behaviour, 1 oracle, library 0).
- `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk cargo fmt --all -- --check`, `rtk gofmt -d rust/oracle/dnsproxy/main.go`, dan `rtk git diff --check`: bersih.
- `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 rtk cargo clippy --workspace --all-targets -- -D warnings`: lolos.
- `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s3-dnsproxy/rust/target/dnsproxy-p2-tmp rtk cargo check --workspace --target aarch64-unknown-linux-gnu`: lolos.
- `cargo test --workspace` mencapai semua tes `agh-dnsproxy`, yang lolos setelah barrier. Workspace kemudian berhenti pada `agh-sys::services_same_as_go`: rootlesskit gagal membuat UID/GID map (`newuidmap`, `write to uid_map failed: Operation not permitted`). Tes tidak dilewati atau dilonggarkan.

## Belum diverifikasi

- `cargo test --workspace` penuh belum PASS karena blocker namespace di atas. Run terbaru gagal pada `agh-sys::services_same_as_go` dengan `rootlesskit unshare -nm does not work here`; tidak menggunakan `AGH_SKIP_NAMESPACE_TESTS`.
- Review independen terhadap P2 DNS64 coverage masih menunggu sesudah commit.
- Review independen DNS proxy oleh agen lain, integrasi dan penggabungan oleh koordinator.
- Benchmark ditahan untuk koordinator dan hanya boleh dijalankan saat tidak ada build/fuzz lain.
