# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. Frontend `client_v2` tidak disentuh.
Keputusan: `DECISIONS.md`. Istilah: `GLOSSARY.md`. Fitur: `FEATURES.md`. Posisi terakhir: `HANDOFF.md`.

| # | Scope | Crate | Status |
|---|---|---|---|
| 0 | Pembanding | `oracle/`, `app-inputs/`, `app-cases/` | Go-Go awal 0 beda di 12 skenario; `agh-mut` ketahuan. Follow-up `harness` `f8e8d5eb` verifies `fastest-addr`/`aged-data` 0 diffs and marks 3/447 directly evidenced features; no `dnsdiff` source changed and positive multi-candidate probe remains BLOCKED by Go hardcoded ports 80/443. Merge pending. |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite` (`f546816d`) |
| 1b | Codec DNS (prasyarat Scope 2 & 3) | `agh-dnsmsg` | selesai 2026-12-26, sudah di `rust-rewrite` |
| 2 | Mesin filter | `agh-urlfilter` | `fc88ab46` plus review follow-up: 96-row Go map; fixed oracle 5,866/0 after adding 16 direct badfilter pairs and two quoted-empty client cases; final updated 600s fuzz running. Go test/vet, all-target, fmt/clippy/aarch64 PASS; source review found no matcher/order/badfilter/rewrite/regex mismatch. Per-rule release memory 155.32 bytes/rule; full application benchmark open. Workspace PASS via native namespace adapter; direct RootlessKit uid_map blocked.
| 3 | Proxy DNS dasar | `agh-dnsproxy` | `s3-dnsproxy` `bfaa0c91` follow-up: focused Go parity menambah SOA TTL, CNAME chain, excluded AAAA, PTR local/global; raw fuzz PASS 601,64s/15.930 scripts/0 beda; fmt/clippy/all-target/aarch64 PASS; W1 review PASS. Benchmark masih terbuka. |
| M1 | Irisan tipis dan benchmark | `agh-slice` | terbuka |
| 3b | Penyimpanan bbolt (prasyarat Scope 4) | `agh-bbolt` | `s-bbolt` `c837be3` tergabung di merge `98137bf`; W2 re-review PASS. P2 direct-open fixture + four repage fixed; targeted test lulus. Gob fuzz 600,30s/14.016.855/0 beda; integrated fmt/clippy/aarch64 PASS; workspace 197 passed/1 ignored via native namespace adapter. |
| 4 | Config | `agh-config`, `agh-net`, `agh-user` | Oracle Go `prep-config` `464e54d0` + map correction `f659f3fe`: 66-row map; direct schema 0–34 compares full payload to stepwise migration; 19 focused edge cases; 7 Go packages + vet PASS. Five rows are partial where case variants remain absent; `aghnet` interface/hosts and unexported `home.configFilePath` remain documented gaps. Rust port menunggu M1. |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | DNSCrypt `3601be01` fixes post-connect retry; final evidence `7e74ea79`. All-target 22 unit + 2 oracle/100,472 generated/0 diff, fmt/clippy/aarch64 PASS; parser fuzz PASS 600.42s/28,943,698/0 diff (seed 1879181995); W1 review PASS; workspace 197 passed/0 failed/0 ignored via native adapter. Go map `e8445d06`: 56 tests/7 packages + vet PASS; 27 rows. |
| 6 | DHCP | `agh-dhcp` | Oracle `prep-dhcp` `9e36a917`: frame v4/v6, route, config validation dan pemetaan tes Go; 660 tes/3 paket + vet lulus. Port Rust, parity, dan veth namespace masih terbuka; implementasi menunggu config. |
| 7 | Filtering | `agh-filtering` | Oracle `prep-runtime` `a8d63bbf` + audit `4b92f01c`: 11 Go packages + vet PASS. W3 audit found missing host-rule/hosts-container, parental/whitelist/client settings, DNS rewrite, rulelist refresh, hashprefix and Safe Search cases; Rust implementation terbuka. |
| 8 | Klien | `agh-client` | Oracle `prep-runtime` `0d76fa46`: test map and 4 focused client cases; storage mutation/conflict, rDNS/WHOIS and other partials remain documented. Go suite/vet PASS; Rust parity and implementation open. |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | Oracle `prep-runtime` `0d76fa46`: maps for querylog (20) and stats (10), with 6 querylog and 2 stats focused cases. Remaining cases are listed partial; Go suite/vet PASS. Rust implementation/parity open. |
| 10 | Pipeline DNS | `agh-dnsforward` | Oracle `prep-runtime` `0d76fa46`: 57-name Go map, adds two pipeline/PTR/early-finish corpora. Exact nine-stage ServeDNS trace and upstream HTTPS/SVCB hint filtering remain unproven; Go suite/vet PASS. Rust implementation/parity open. |
| 11 | Sistem | `agh-sys` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite`; fuzz 600 s belum diulang sesudah ubahan `run` |
| 12 | Web dan API | `agh-home` | terbuka |
| 13 | Integrasi | semua | terbuka |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.
