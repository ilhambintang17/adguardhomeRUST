# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. Frontend `client_v2` tidak disentuh.
Keputusan: `DECISIONS.md`. Istilah: `GLOSSARY.md`. Fitur: `FEATURES.md`. Posisi terakhir: `HANDOFF.md`.

| # | Scope | Crate | Status |
|---|---|---|---|
| 0 | Pembanding | `oracle/`, `app-inputs/`, `app-cases/` | selesai, diverifikasi 2026-12-26 (Go lawan Go 0 beda di 12 skenario; `agh-mut` ketahuan) |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite` (`f546816d`) |
| 1b | Codec DNS (prasyarat Scope 2 & 3) | `agh-dnsmsg` | selesai 2026-12-26, sudah di `rust-rewrite` |
| 2 | Mesin filter | `agh-urlfilter` | `s2-urlfilter` `36f6c944` + mapping `1e65f144`, clean. Final fuzz 600,0013s/5.837/3.625.536/0 beda; crate gates PASS, workspace UID-map BLOCKED. Review tak menemukan source mismatch; 96-test map memiliki partial/exceptions yang masih perlu ditinjau, dan per-rule memory benchmark belum dilakukan. |
| 3 | Proxy DNS dasar | `agh-dnsproxy` | `s3-dnsproxy` `856af40f` + WIP. Focused Go parity menambah SOA TTL, CNAME chain, excluded AAAA, PTR local/global cases dan lulus. fmt/clippy/all-target/fuzz 600s dan re-review sedang berjalan; workspace sebelumnya UID-map block; benchmark masih terbuka. |
| M1 | Irisan tipis dan benchmark | `agh-slice` | terbuka |
| 3b | Penyimpanan bbolt (prasyarat Scope 4) | `agh-bbolt` | `s-bbolt` `c837be3` WIP. P2 direct-open fixture diperbaiki; targeted test lulus. Gob fuzz 600,30s/14.016.855/0 beda, page-size, Go common/freelist, fmt/clippy/workspace/aarch64 dilaporkan lulus. Re-review independen/merge wajib. |
| 4 | Config | `agh-config`, `agh-net`, `agh-user` | Oracle migrasi+bootstrap+session+tls `prep-config` `63d3d6d6` (siap), port menunggu M1 dan `agh-bbolt`. |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | `s5-dnscrypt` `6a109702` + WIP: certificate/framing/packet/client/server; Go↔Rust interop 4 UDP/TCP client/server combinations pass; parser short run 93.404/0. Fuzz 600s, full Go test audit, gate/review masih terbuka. |
| 6 | DHCP | `agh-dhcp` | Oracle `prep-dhcp` `9e36a917`: frame v4/v6, route, config validation dan pemetaan tes Go; 660 tes/3 paket + vet lulus. Port Rust, parity, dan veth namespace masih terbuka; implementasi menunggu config. |
| 7 | Filtering | `agh-filtering` | Oracle `prep-runtime` `a8d63bbf` siap (`go test` lolos); implementasi Rust menunggu M1 & config. |
| 8 | Klien | `agh-client` | Oracle `prep-runtime` `a8d63bbf` siap; implementasi Rust terbuka. |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | Oracle `prep-runtime` `a8d63bbf` siap; implementasi Rust terbuka. |
| 10 | Pipeline DNS | `agh-dnsforward` | Oracle `prep-runtime` `a8d63bbf` siap; implementasi Rust terbuka. |
| 11 | Sistem | `agh-sys` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite`; fuzz 600 s belum diulang sesudah ubahan `run` |
| 12 | Web dan API | `agh-home` | terbuka |
| 13 | Integrasi | semua | terbuka |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.
