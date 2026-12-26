# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. Frontend `client_v2` tidak disentuh.
Keputusan: `DECISIONS.md`. Istilah: `GLOSSARY.md`. Fitur: `FEATURES.md`. Posisi terakhir: `HANDOFF.md`.

| # | Scope | Crate | Status |
|---|---|---|---|
| 0 | Pembanding | `oracle/`, `app-inputs/`, `app-cases/` | selesai, diverifikasi 2026-12-26 (Go lawan Go 0 beda di 12 skenario; `agh-mut` ketahuan) |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite` (`f546816d`) |
| 1b | Codec DNS (prasyarat Scope 2 & 3) | `agh-dnsmsg` | selesai 2026-12-26, sudah di `rust-rewrite` |
| 2 | Mesin filter | `agh-urlfilter` | `s2-urlfilter` `36f6c944` + map `1e65f144` + regressions `141ef665` + evidence `03b80c71`. Five exact DNS cases added, Go test/vet PASS; final fuzz 600s pending. Prior gates passed except workspace UID-map; web/API exceptions and per-rule memory need review. |
| 3 | Proxy DNS dasar | `agh-dnsproxy` | `s3-dnsproxy` `bfaa0c91` follow-up: focused Go parity menambah SOA TTL, CNAME chain, excluded AAAA, PTR local/global; raw fuzz PASS 601,64s/15.930 scripts/0 beda; fmt/clippy/all-target/aarch64 PASS; W1 review PASS. Benchmark masih terbuka. |
| M1 | Irisan tipis dan benchmark | `agh-slice` | terbuka |
| 3b | Penyimpanan bbolt (prasyarat Scope 4) | `agh-bbolt` | `s-bbolt` `c837be3` tergabung di merge `98137bf`; W2 re-review PASS. P2 direct-open fixture + four repage fixed; targeted test lulus. Gob fuzz 600,30s/14.016.855/0 beda; integrated fmt/clippy/aarch64 PASS; workspace 197 passed/1 ignored via native namespace adapter. |
| 4 | Config | `agh-config`, `agh-net`, `agh-user` | Oracle `prep-config` `63d3d6d6` + audit `caa086ca`: 7 Go packages tests + vet PASS. W1 audit found missing test map, direct migration loop omits current schema 34, and payload parity is unchecked; Go-oracle fixes are underway. Rust port menunggu M1 dan `agh-bbolt`. |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | DNSCrypt code `b05f5de6`, Go map `e8445d06`: upstream Go 56 tests/7 packages + vet PASS; 27 mapped/partial/N-A rows. All-target tests PASS (21 unit + 2 oracle; 98.476 cases/0 beda), fmt/clippy/aarch64 PASS. Candidate fallback after an established connection is broader than Go; fix, final 600s fuzz and re-review pending. |
| 6 | DHCP | `agh-dhcp` | Oracle `prep-dhcp` `9e36a917`: frame v4/v6, route, config validation dan pemetaan tes Go; 660 tes/3 paket + vet lulus. Port Rust, parity, dan veth namespace masih terbuka; implementasi menunggu config. |
| 7 | Filtering | `agh-filtering` | Oracle `prep-runtime` `a8d63bbf` + audit `4b92f01c`: 11 Go packages tests + vet PASS; residual cases listed in HANDOFF. Rust implementation menunggu M1/config. |
| 8 | Klien | `agh-client` | Oracle/runtime Go audit PASS; client parity cases, Rust implementation terbuka. |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | Oracle/runtime Go audit PASS; querylog/stats parity cases, Rust implementation terbuka. |
| 10 | Pipeline DNS | `agh-dnsforward` | Oracle/runtime Go audit PASS; full nine-stage parity tests, Rust implementation terbuka. |
| 11 | Sistem | `agh-sys` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite`; fuzz 600 s belum diulang sesudah ubahan `run` |
| 12 | Web dan API | `agh-home` | terbuka |
| 13 | Integrasi | semua | terbuka |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.
