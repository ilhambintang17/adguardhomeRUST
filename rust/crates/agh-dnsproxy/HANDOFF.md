# agh-dnsproxy

Implementasi dasar `dnsproxy` v0.87.1. Modul mencakup UDP/TCP, cache, route upstream, EDNS Client Subnet, rate limit, DNS64, pending/coalescing, dan seleksi fastest-address. ID upstream berasal dari OS RNG.

## WIP 2026-12-27 (dihentikan karena batas pemakaian; menggantikan catatan lama yang bertentangan)

Selesai:
- Socket QUIC diikat saat koneksi pertama; tes jaringan QUIC (reuse, 0-RTT, ALPN) lulus di host ini.
- `Config::messages` (`MessageConstructor`), `Request::connection` (`ConnectionInfo`: SNI, Host, path ter-encode), `Resolution::statistics` (`QueryStatistics`, termasuk upstream jawaban cache), `Config::trusted_proxies`, `Config::http_server_header`, `Proxy::doh_client_address`.
- NXDOMAIN nama privat tanpa upstream kini di-scrub seperti Go (EDNS).
- DoT dan DoH h1/h2 memakai ulang koneksi (commit terakhir).

Belum:
- Listener DNSCrypt di `ListenerConfig`: butuh handler `agh-dnscrypt::Resolver::start` yang bisa tidak membalas (`Result<Option<Msg>, Error>`), karena Go membuang klien DNSCrypt yang diblokir. Permintaan ke pemilik `agh-dnscrypt`.
- Peta `GO-TEST-MAP.md` belum diperbarui; tes Go tersisa: quicTruncatedRequest, pool DoT race/deadline, bootstrapTimeout, DoTBootstrap, UpstreamsInvalidBootstrap.
- `agh-dnsforward` (branch s1-os) perlu: isi `Request::connection` pada literalnya, pakai `Request::connection` untuk `Transport` (path ClientID di-unescape sendiri), `Resolution::statistics`, `Config::messages`; `refuse_any` proxy boleh dinyalakan.

Belum diverifikasi:
- `plain_proxy_go` sekali GAGAL (oracle.rs:989) pada `cargo test -p agh-dnsproxy` penuh, lalu lulus 3 kali berturut; penyebab belum dicari.
- Fuzz 600 s belum dijalankan setelah perubahan ini (hanya 20 s: 703 script, 0 beda).
- `cargo test --workspace`; aarch64 gagal karena `aarch64-linux-gnu-gcc` tidak ada.
- IPv6 zone pada header real-IP dibuang (Go menyimpannya).

Perintah berikutnya (dari `rust/`, `S=<akar>/rust/tools/slot.sh`, `TMPDIR=$PWD/target/tmp-s5`):
1. `AGH_FUZZ_SECS=150 sh $S cargo test -p agh-dnsproxy --test oracle plain_proxy_go -- --nocapture` (tangkap kegagalan)
2. `AGH_FUZZ_SECS=600 sh $S cargo test -p agh-dnsproxy --test oracle -- --nocapture`
3. `sh $S cargo fmt --all -- --check && sh $S cargo clippy --workspace --all-targets -- -D warnings && sh $S cargo test -p agh-dnsproxy`

## Posisi terakhir

- `Request::custom_upstream` memakai route dan cache per-request; cache custom terisolasi, dapat dinonaktifkan/dikosongkan, dan route tak cocok kembali ke route global. Request private tetap mengikuti perilaku Go.
- Mode parallel mengirim query ke semua kandidat dan memilih jawaban non-SERVFAIL pertama tanpa membatalkan request lain, sesuai Go. Tes menunggu semua stub menerima query sebelum teardown.
- Tes perilaku menambahkan cakupan custom upstream/cache dan sepuluh kasus `ValidatePrivateConfig` dari Go. Kasus `fastest_addr` memakai dua kandidat loopback berbeda dengan TCP port tinggi lokal.
- Harness oracle menutup stub Rust sebelum menjalankan Go; proses Go dibersihkan dengan RAII. Pengikatan pasangan UDP/TCP memakai retry terbatas untuk mengatasi benturan port ephemeral. Untuk `UpstreamModeParallel`, oracle Go menunggu bounded sampai kedua stub mencatat semua query sebelum mengambil counter; Go memang meluncurkan semua upstream serentak tetapi dapat mengembalikan jawaban cepat sebelum handler upstream lambat dijadwalkan.
- Temuan coverage P2 DNS64 ditangani dengan fixed Go-parity scripts untuk SOA TTL, CNAME chain synthesis, filtering AAAA di prefix DNS64, dan PTR local/global. Pemetaan test Go ke kasus Rust ada di [GO-TEST-MAP.md](GO-TEST-MAP.md). Perubahan ini menambah kasus uji saja; core DNS64 tidak diubah.

## Scope 5: encrypted DNS transports (A3)

- Implemented DoT, DoH HTTP/1.1 and HTTP/2, DoH3, DoQ, and DNSCrypt upstream/server coverage. DoH H1/H2/H3 sends GET with an unpadded base64url `dns` parameter and DNS ID 0; DoT negotiates ALPN `dot`; DoQ uses DNS ID 0. `DohRaceUpstream` races HTTP/3 against automatic H2/H1 and returns the first successful result.
- `upstream_from_stamp` follows Go stamp routing: the stamp server address is the bootstrap IP, the provider remains the TLS name/authority, and transport default ports are used. Plain stamps retain their explicit address/port. The new Go-oracle mode compares valid local addresses and all five stamp protocols.
- After the scope 5 follow-up, `cargo test -p agh-dnsproxy --all-targets` passed: 4 unit, 10 behavior, 3 Go-oracle, and 16 transport tests. It required local-loopback and Go build-cache access. `upstream_address_parser_matches_go` now covers the complete Go invalid-address table as well as valid local scheme/stamp cases.
- QUIC clients enable rustls early data, and the shared DoQ/DoH3 listener TLS config accepts early data. `src/upstream_quic.rs::tests::quic_upstreams_accept_resumed_0rtt` warms both session caches, forces fresh connections, and asserts the resumed DoQ and H3 early-data acceptance futures resolve to `true`; its targeted run passed 1/1 after the change.
- A public `BootstrapResolver` API and `upstream_from_address_with_bootstrap` / `upstream_from_stamp_with_bootstrap` constructors use caller-provided IP results for upstream domains and keep all returned candidates in resolver order. `tests/oracle.rs::custom_bootstrap_for_domain_upstream_matches_go` uses a reserved `.invalid` name and a loopback UDP stub; Go's `upstream.StaticResolver` and Rust's custom resolver return the same DNS response.
- `upstream_config::tests::doh_race_returns_the_lower_latency_protocol_response` deterministically tests H2-first and H3-first completions using one ready and one pending exchange. `upstream_address_parser_matches_go` now covers all 13 Go bad-address cases, including domain-name validation errors.
- After the final 0-RTT source change, `AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122606 cargo test -p agh-dnsproxy --test oracle -- --nocapture` passed 15,288 scripts with 0 differences; the random phase took 600 seconds and the suite 601.67 seconds.
- After the Scope 5 race/bootstrap/error-parity follow-up, from `rust/`, `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 TMPDIR=/home/atomic/Documents/Tools/adguardrust/adguardhome-rs/.worktrees/s3-dnsproxy/rust/target/tmp-a3-dnsproxy AGH_FUZZ_SECS=600 AGH_FUZZ_SEED=2026122607 sh /home/atomic/Documents/Tools/adguardrust/adguardhome-rs/rust/tools/slot.sh cargo test -p agh-dnsproxy --test oracle -- --nocapture` passed 12,343 scripts with 0 differences; the random phase took 600 seconds and the suite 601.78 seconds (3 passed, 0 failed).
- Scope 5 review follow-up added Go's four DoQ ALPN compatibility tokens and exact malformed-stamp error parity, including Go URL normalization of empty `sdns://` to `sdns:`. RED was observed for both before the source fixes. Focused `cargo test -p agh-dnsproxy --lib doq_upstream_advertises_go_compatibility_alpn_protocols` and `cargo test -p agh-dnsproxy --test oracle invalid_sdns_addresses_match_go` each passed 1/1. `cargo fmt -p agh-dnsproxy -- --check` and `cargo clippy -p agh-dnsproxy --all-targets -- -D warnings` passed. The updated connection-reuse assertion is inside `quic_upstreams_accept_resumed_0rtt`; execution is blocked here because QUIC socket binding returns `Operation not permitted`. `rootlesskit unshare -nm` itself cannot start (`fork/exec /proc/self/exe: operation not permitted`). The AArch64 check is blocked because `aarch64-linux-gnu-gcc` is missing. A fresh 600-second fuzz and a clean full crate test run remain outstanding after these changes.
- Static comparison against Go's `newDoQ`/`newDoH` found that Go construction creates a lazy dialer and does not bind sockets; Rust currently calls `Endpoint::client` in both constructors. A new Go-oracle test checks H3 and DoQ address construction without network access. The test is added but still needs its focused Cargo run; implementation is queued after that RED result. Keep actual exchange/reuse/0-RTT tests marked network-blocked if the host still denies socket binding.
- After the scope 5 follow-up, `cargo fmt --all -- --check`, workspace clippy `-D warnings`, Go `gofmt -d`, and `go test ./...` passed. `cargo test -p agh-dnsproxy --all-targets` passed 33 tests (4 unit, 10 behavior, 3 oracle, 16 transport). `cargo test --workspace` passed preceding crates and stopped at `agh-sys::services_same_as_go`: rootlesskit could not map UID/GID (`newuidmap` write to `uid_map` denied); no namespace test was skipped. The AArch64 check remains blocked because `aarch64-linux-gnu-gcc` is unavailable.
- The three previously reported gaps are covered by the deterministic race test, the expanded Go bad-address oracle cases, and the custom-bootstrap Go-oracle exchange above.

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
