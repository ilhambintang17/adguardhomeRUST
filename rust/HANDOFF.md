# Serah terima

## Ambil alih dari Codex, 2026-12-27 17:00

Codex berhenti karena limit (reset 18.22) tanpa serah terima akhir. Claude mengambil alih sebagai koordinator dengan 5 subagent. **Kalau goal Codex dilanjutkan bersamaan, dua koordinator akan menulis worktree yang sama: matikan goal-nya dulu.**

Saat diambil alih: tidak ada cargo/go yang berjalan, stash kosong. Yang belum ter-commit sudah disimpan: `prep-dhcp` `4d25732e` (DHCPv6 Confirm, belum diverifikasi), `Cargo.lock` di `prep-runtime` `6da54e66`, `s1-json` `96fa4da9`, `s3-dnsproxy` `1022289a`. Disk 99% penuh; cache build (`rust/target` dan `.worktrees/*/rust/target`) dihapus.

Subagent Codex yang sudah selesai: transport DNS, review net/user (menemukan P1 name constraint berawalan titik), peta DHCP, review runtime dan config, W1-W4, gelombang 1 (dnsproxy, bbolt, urlfilter). Rincian per scope ada di bawah dan di `REPORT.md`; klaim PASS Codex belum diverifikasi ulang.

Gelombang pertama 5 agen: review `agh-config`; review `agh-net`/`agh-user`; penulis DHCP; penulis filtering; penulis dnsforward. Antre: transport (scope 5), querylog/stats, client, ukur urlfilter, `agh-home`.

Diperbarui 2026-12-27 setelah resume. Posisi, pembagian scope, dan syarat penuh: `../../PROMPT-LANJUT.md`. Status per scope: `MAP.md`. Bukti dan kekurangannya: `REPORT.md`.

## Posisi live
- Checkout utama `rust-rewrite` bersih; perubahan handoff terbaru sudah dikomit. Gate historis dan semua batasan yang belum terbukti tetap tercatat di `REPORT.md`; jangan menganggap pekerjaan worktree sudah tergabung.
- Runtime saat ini menyediakan koordinator + 3 subagent aktif (batas 4 total). Semua Cargo lewat `rust/tools/slot.sh`; pada saat pembaruan, A2 memegang giliran Cargo untuk Scope 6, sementara A1 dan Scope 9 bekerja tanpa kompilasi. Slot penulis yang selesai langsung dialihkan ke scope berikutnya.
- A1 menyelesaikan Scope 2 pada `.worktrees/s2-urlfilter`, commit `014f965c` (`wip: measure urlfilter memory per rule`), worktree bersih. Laporan agen: fmt, test seluruh target (5.866 input tetap, 0 beda), clippy, aarch64, dan lima putaran ukur memori per aturan lulus; median yang dilaporkan 158,02 B/rule dan RSS warmed 18.112 KiB untuk Rust vs 6.875,83 B/rule dan 679.476 KiB untuk Go. Bukti belum diverifikasi ulang koordinator, review dan merge belum dilakukan. Agen sekarang ditugaskan ke Scope 5 transport di worktree `.worktrees/s3-dnsproxy`; `rust/Cargo.lock` di worktree itu sudah kotor sebelum tugas dan tidak boleh disentuh agen.
- A2 melanjutkan Scope 6 DHCP di `.worktrees/prep-dhcp`. Commit `7f03b0e1` membetulkan normalisasi hostname; `dab88aa` menambah DHCPv6 Confirm; `979e167` menambah RELEASE→rediscover. Agen melaporkan Go oracle PASS dan focused tests baru menunggu giliran Cargo; fuzz 600 detik, namespace/veth, remaining map dan full server masih terbuka. A2 sekarang memegang giliran Cargo.
- Scope 9 di `.worktrees/s1-json` commits sampai `2051f8d` menambah client/filter fields, stats interop, rotasi `.1`, HTTP service/rule fields, dan `older_than` between-row. Agen melaporkan Go suites PASS serta focused Rust (14 querylog + 10 stats) PASS; Rust test baru untuk between-row belum dikompilasi. Parity HTTP model/Go-test map masih partial. Ada `rust/Cargo.lock` dirty yang tidak disentuh agen; koordinator harus rekonsiliasi.
- Scope 8, branch `s1-base`, WIP source commit `884b3370` dan evidence/map commit `5b5810cc`; lock entry dikomit di `2b7c7652`. fmt, focused tests (15 unit + 6 identity + 3 IP set + 7 storage), clippy `-D warnings`, aarch64, dan Go client oracle (2.172s) PASS untuk source terkini. Review findings close blocking dan dial first address sudah diperbaiki. IpSet core belum punya adapter Linux netfilter; fuzz/differential, full Go map, adapter, dan review ulang masih terbuka. Workspace gate terblokir oleh loopback/UID map.
- Scope 10 tetap tanpa implementasi Rust. Worktree `.worktrees/s1-os` berisi 11 fixed Go oracle cases dan scaffold test-first (checkpoint `c2f4d14b`); oracle PASS, focused Cargo merah belum dibuktikan. Lanjutkan setelah Scope 9 checkpoint.
- Scope 5 transport di `.worktrees/s3-dnsproxy`, commits `673c0a1` dan `ab55a327`, menambah DoQ ALPN empat token, malformed stamp parity, serta test-first lazy QUIC constructor. Agen melaporkan RED lalu focused PASS untuk dua pertama; lazy constructor menunggu giliran build. Full crate test terhalang bind socket QUIC; namespace gagal `fork/exec ... operation not permitted`; aarch64 gagal karena compiler silang tidak ada. Reuse koneksi QUIC, fuzz 600s, full workspace, review dan integrasi masih terbuka. Agen tidak boleh mengubah `Cargo.lock` dirty yang sudah ada.
- Scope 8, 10, 12, dan 13 serta pekerjaan merge/review/integrasi masih terbuka; verifikasi semua status langsung dari worktree sebelum merge. Scope 8 di `.worktrees/s1-base` sudah memiliki WIP `agh-client`, tetapi Linux netfilter adapter, map Go lengkap, fuzz/diff dan review ulang masih terbuka.

## Lingkungan
- RAM 12 GB, 12 thread. Semua cargo lewat `rust/tools/slot.sh`.
- Gate: `sh rust/tools/slot.sh sh rust/tools/gate.sh`. `rootlesskit` host gagal menulis `uid_map`; skrip memakai `unshare -Urnm`, tanpa skip.
- aarch64: `aws-lc-sys` butuh compiler C silang yang belum ada.

## Keputusan yang menunggu pengguna
- CBC di `override_tls_ciphers` (ADR-018).
- Skrip service menjalankan `$(...)`/backtick dari argumen sebagai root, sama seperti Go. Memperketat berarti beda perilaku.

## Perintah pembanding
```bash
P=github.com/AdguardTeam/AdGuardHome/internal/version
go build -trimpath -ldflags "-s -w -X $P.version=v0.108.0-rs.0 -X $P.channel=development -X $P.committime=1766600000" -o bin/agh-go .
go build -o bin/dnsdiff ./rust/oracle/dnsdiff
go build -o bin/goslice ./rust/oracle/goslice
go build -o bin/ageddata ./rust/oracle/ageddata
bin/dnsdiff -a bin/agh-go -b <binary> -n 8000 -par 6
python3 rust/oracle/authdiff.py bin/agh-go <binary>
python3 rust/oracle/netnsdiff.py bin/agh-go <binary>
python3 rust/oracle/installdiff.py bin/agh-go <binary>
rust-anything app replay . --build ./<binary>
python3 rust/bench/bench.py go=bin/agh-go goslice=bin/goslice rust=<binary> --lists both --rounds 5
```

## Scope 12 Go-only preparation and route oracles

- `rust/spec/home.md` inventories the four worker groups, live Go routes,
  first-run versus installed-mode behavior, request shapes, and side-effect
  boundaries. `rust/oracle/home/GO-TEST-MAP.md` records exact tests and gaps.
- `profile_oracle.go` overlays `profile_overlay.go.overlay` into a virtual
  `internal/home` test file. Profile and auth/session cases run through locally
  constructed installed-mode muxes, real route wrappers, and auth middleware.
  The runner also overlays `dns_admin_overlay.go.overlay` into a virtual
  `internal/dnsforward` test file and calls the real DNS handlers through a
  local `Server.Prepare` mux; it never starts the DNS server.
  This is not `home.run` and does not prove integration with the shared
  application mux. The profile scanner asserts all 12 IDs exactly once and
  reads its temporary config snapshot from disk for each case. The TLS
  managers are disabled and have no watcher/background loop.
- The client oracle adds 18 request-only JSONL cases mapped exactly to the four
  Go tests `TestClientsContainer_HandleAddClient`, `HandleDelClient`,
  `HandleUpdateClient`, and `HandleSearchClient`. It exercises each through a
  locally constructed installed-mode mux and records live status, headers,
  body, config-modifier count, persistent names, and a test-owned config
  snapshot. It asserts all 18 IDs occur exactly once and checks status, apply
  count, and client count after every case. The snapshot is a test-only JSON
  view of `configmgr.ClientsConfig`, not Go YAML serialization parity.
- The DNS admin oracle adds 11 request-only cases: the existing Go
  `TestDNSForwardHTTP_handleGetConfig/all_right`,
  `TestDNSForwardHTTP_handleSetConfig/{blocked_response_ttl,upstream_dns_bad}`
  shapes, plus source-backed protection and access-list requests. It records
  live status, headers, body, modifier calls, and state read back from a
  test-owned temp JSON snapshot. Its initial blocked-host state is the Go
  default `version.bind`, `id.server`, and `hostname.bind`; successful access
  writes replace that state. `Server.Start` is not called, listener slices
  are empty, and there is no socket or upstream request.
- Current Go-only command from the repository root, using a fresh writable
  cache/temp directory:
  ```sh
  set -eu
  tmpdir=$(mktemp -d /tmp/agh-home-dns-s1os-XXXXXX)
  trap 'rm -rf "$tmpdir"' EXIT
  GOCACHE="$tmpdir/gocache" TMPDIR="$tmpdir" rtk go run ./rust/oracle/home/profile_oracle.go
  ```
  Result: exit 0. The runner selected exactly `TestHomeProfileOracle`,
  `TestHomeAuthOracle`, `TestHomeClientsOracle`, `TestDNSAdminOracle`,
  `TestWeb_HandleGetProfile`, `TestWeb_HandlePutProfile`, `TestAuthMiddlewareDefault`,
  `TestAuthMiddlewareDefault_public`, `TestAuth_ServeHTTP_logout`,
  `TestClientsContainer_HandleAddClient`, `TestClientsContainer_HandleDelClient`,
  `TestClientsContainer_HandleUpdateClient`, and
  `TestClientsContainer_HandleSearchClient`, with `-count=1 -v -overlay` in
  `./internal/home` and `./internal/dnsforward`.
  The profile 12-case oracle, auth 9-case oracle, client 18-case oracle, both
  profile tests, all four client test groups, both middleware tests, and logout
  test passed. The DNS 11-case oracle passed as well.
- Historical baseline: `TestAuth_ServeHTTP_auth` was run in an earlier overlay
  pass and without the overlay in a fresh Go cache. Both runs had three
  `/control/status` rows expecting 200 and receiving 500; other named route
  rows passed. The test and assertions remain unchanged. The current focused
  runner excludes only this known failing top-level test; it does not claim
  status-route coverage.
- `GET /control/clients` remains untested because there is no direct Go handler
  test and its handler calls `Storage.UpdateDHCP`. The oracle uses
  `client.EmptyDHCP`, nil hosts/ARP, does not call `Storage.Start`, and never
  invokes GET. No socket bind, Cargo/Rust build/fuzz/benchmark, host interface
  operation, DHCP probe, service command, updater request, or Rust comparison
  was run.
- `POST /control/test_upstream_dns` stays blocked/uncovered because the real
  handler performs upstream checks; `POST /control/cache_clear` is uncovered
  because it mutates runtime caches. Existing DNS HTTP test bodies that call
  `Server.Start` remain unselected; the overlay runs the same real handlers
  without starting listeners.
- Still open: install and mobileconfig, persistent session reopen, auth rate
  limits, GL.iNet auth, direct logout no-cookie/invalid-token branches, shared
  application mux integration, GET clients, all other route groups, and every
  Rust route comparison. The auth no-cookie/malformed-cookie cases stop at
  middleware and do not cover direct handler branches.
- Next: coordinator reviews this Go-only checkpoint and schedules the next
  Scope 12 route group; no `agh-home` Rust implementation exists yet.
- Interrupted WIP saved 2026-12-27: `profile_oracle.go` now registers a
  filtering overlay and selects Safe Browsing, Parental, and rewrite handler
  tests. `filtering_routes_cases.jsonl` contains 28 request-sequence cases.
  This WIP was not run or reviewed before stop; do not treat it as PASS. The
  overlay source and case consumer still need inspection, the case count and
  IDs need exact-once assertions, then run the Go oracle with a fresh cache.
