# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. Frontend `client_v2` tidak disentuh.
Keputusan: `DECISIONS.md`. Istilah: `GLOSSARY.md`. Fitur: `FEATURES.md`. Posisi terakhir: `HANDOFF.md`.

| # | Scope | Crate | Status |
|---|---|---|---|
| 0 | Pembanding | `oracle/`, `app-inputs/`, `app-cases/` | Go-Go awal 0 beda di 12 skenario; `agh-mut` ketahuan. Follow-up `harness` `f8e8d5eb` verifies `fastest-addr`/`aged-data` 0 diffs and marks 3/447 directly evidenced features; no `dnsdiff` source changed and positive multi-candidate probe remains BLOCKED by Go hardcoded ports 80/443. Merge pending. |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite` (`f546816d`) |
| 1b | Codec DNS (prasyarat Scope 2 & 3) | `agh-dnsmsg` | selesai 2026-12-26, sudah di `rust-rewrite` |
| 2 | Mesin filter | `agh-urlfilter` | Merged `f92719c7` from `0629ceb4`: 96-row Go map; fixed oracle 5,866/0; 16 badfilter pairs + two quoted-empty client cases; final fuzz 600.011s/3,752,928/0 diff; Go test/vet, all-target, fmt/clippy/aarch64 PASS; source review PASS. Integrated workspace 201 passed/1 ignored via native adapter, no skip. Per-rule release memory 155.32 bytes/rule; full app benchmark open. Direct RootlessKit uid_map blocked.
| 3 | Proxy DNS dasar | `agh-dnsproxy` | Merged `ab479c28` from `bfaa0c91`: Go parity cases for SOA TTL, CNAME chain, excluded AAAA, PTR local/global; raw fuzz PASS 601.64s/15,930/0 diff; fmt/clippy/all-target/aarch64 and W1 review PASS. Integrated workspace 212 passed/1 ignored via native adapter, no skip. Solo benchmark open. |
| M1 | Irisan tipis dan benchmark | `agh-slice` | LULUS 2026-12-27: 5 putaran, menang di semua skenario lawan `agh-go` dan `goslice` (`bench/results/m1-642c7b30.md`) |
| 3b | Penyimpanan bbolt (prasyarat Scope 4) | `agh-bbolt` | `s-bbolt` `c837be3` tergabung di merge `98137bf`; W2 re-review PASS. P2 direct-open fixture + four repage fixed; targeted test lulus. Gob fuzz 600,30s/14.016.855/0 beda; integrated fmt/clippy/aarch64 PASS; workspace 197 passed/1 ignored via native namespace adapter. |
| 4 | Config | `agh-config`, `agh-net`, `agh-user` | dijeda 2026-12-27, belum di-merge: `agh-config` `dd58564c` (`s2-urlfilter`), `agh-net`+`agh-user` `f41706c1` (`s5-dnscrypt`, temuan review terbuka). Oracle `prep-config` `493a3191`: 66-row map; direct schema 0–34/full payload compare; focused schema 5→6/8→9, 16 QUIC inputs, untrusted TLS and HasIPAddrs branches; local aghnet/hosts cases. Seven Go packages + vet PASS. `TestHostsContainer_PathsToPatterns`, interface enumeration and Linux `TestHasStaticIP` remain partial/blocked at unexported or package-private seams. Rust port waits for M1; no Rust parity. |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | DNSCrypt merged `06c791a8` from evidence commit `7e74ea79`; post-connect retry fix `3601be01`. All-target 22 unit + 2 oracle/100,472/0, fmt/clippy/aarch64 PASS; parser fuzz 600.42s/28,943,698/0; W1 review PASS. Integrated workspace 236 passed/1 ignored via native adapter, no skip. Go map: 56 tests/7 packages + vet PASS; 27 rows. |
| 6 | DHCP | `agh-dhcp` | Go oracle `prep-dhcp` `7c90edba`: expired leases, v6 pool exhaustion, Solicit→Request, malformed/zero MAC, expired v4 allocation, INIT-REBOOT, checker injection and ICMP config cases. Full Rapid Commit and INIT-REBOOT response options are now asserted. Go tests/vet/gofmt PASS. Partial rows 82, 85, 96–101, 112–113, 118 remain; final independent re-review, Rust parity, veth/namespace proof remain. |
| 7 | Filtering | `agh-filtering` | Go oracle `prep-runtime` `3e1f09c3`: five scope maps/167 upstream Test/Fuzz names, including filtering 54; nine focused filter cases plus loopback rulelist tests. Go suite/vet/gofmt PASS. Exact upstream refresh behavior, parser fuzz and listed partials remain open; Rust implementation/parity open. |
| 8 | Klien | `agh-client` | Oracle `prep-runtime` `3e1f09c3`: test map and 4 focused client cases; storage mutation/conflict, rDNS/WHOIS and other partials remain documented. Go suite/vet PASS; Rust parity and implementation open. |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | Oracle `prep-runtime` `3e1f09c3`: maps for querylog (20) and stats (10), with 6 querylog and 2 stats focused cases. Remaining cases are listed partial; Go suite/vet PASS. Rust implementation/parity open. |
| 10 | Pipeline DNS | `agh-dnsforward` | Oracle `prep-runtime` `3e1f09c3`: 57-name Go map, two pipeline/PTR/early-finish corpora. `TestServer_timeout` is deterministic but private config prevents exact script output; `TestServerRace` upstream test is skipped. Exact nine-stage ServeDNS trace and upstream HTTPS/SVCB hint filtering remain unproven; Go suite/vet PASS. Rust implementation/parity open. |
| 11 | Sistem | `agh-sys` | selesai 2026-12-26: direview, temuan diperbaiki, sudah di `rust-rewrite`; fuzz 600 s belum diulang sesudah ubahan `run` |
| 12 | Web dan API | `agh-home` | terbuka |
| 13 | Integrasi | semua | terbuka |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.
