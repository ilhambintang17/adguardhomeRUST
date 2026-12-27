# Serah terima

## Serah terima 2026-12-27 (agen dihentikan karena limit)

Prompt lanjutan dan keadaan tiap scope: `../../PROMPT-LANJUT.md`. Itu lebih baru daripada bagian di bawah.

## Ambil alih dari Codex, 2026-12-27 17:00

Codex berhenti karena limit (reset 18.22) tanpa serah terima akhir. Claude mengambil alih sebagai koordinator dengan 5 subagent. **Kalau goal Codex dilanjutkan bersamaan, dua koordinator akan menulis worktree yang sama: matikan goal-nya dulu.**

Saat diambil alih: tidak ada cargo/go yang berjalan, stash kosong. Yang belum ter-commit sudah disimpan: `prep-dhcp` `4d25732e` (DHCPv6 Confirm, belum diverifikasi), `Cargo.lock` di `prep-runtime` `6da54e66`, `s1-json` `96fa4da9`, `s3-dnsproxy` `1022289a`. Disk 99% penuh; cache build (`rust/target` dan `.worktrees/*/rust/target`) dihapus.

Subagent Codex yang sudah selesai: transport DNS, review net/user (menemukan P1 name constraint berawalan titik), peta DHCP, review runtime dan config, W1-W4, gelombang 1 (dnsproxy, bbolt, urlfilter). Rincian per scope ada di bawah dan di `REPORT.md`; klaim PASS Codex belum diverifikasi ulang.

Gelombang pertama 5 agen: review `agh-config`; review `agh-net`/`agh-user`; penulis DHCP; penulis filtering; penulis dnsforward. Antre: transport (scope 5), querylog/stats, client, ukur urlfilter, `agh-home`.

Diperbarui 2026-12-27 setelah resume. Posisi, pembagian scope, dan syarat penuh: `../../PROMPT-LANJUT.md`. Status per scope: `MAP.md`. Bukti dan kekurangannya: `REPORT.md`.

## Posisi live
- Checkout utama `rust-rewrite` berada di `9519e198` dan bersih. Tidak ada koordinator lain aktif; tiga subagent saat ini adalah Scope 6 DHCP, Scope 5 transport, dan Scope 7 filtering. Semua Cargo lewat `rust/tools/slot.sh`; A2 memegang antrean untuk memperbaiki temuan fuzz DHCP. Jangan menganggap worktree sudah tergabung ke main.
- Scope 4 config: `.worktrees/s2-urlfilter` sudah disinkronkan dengan `rust-rewrite` pada merge commit `bdd7410` (konflik Cargo.lock disatukan, KNOWN_BUGS menggabungkan kedua sisi, oracle `inspect.go` mempertahankan `load`/`yaml`/`bcrypt` dan panic capture). Koordinator menjalankan ulang `cargo test -p agh-config`: 4 load + 8 oracle PASS. Fixture open `fuzz-600s-port3-0.yaml` masih tracked dan belum ditutup; fuzz dua seed, clippy/aarch64 terkini, review independen, dan merge ke main belum dilakukan.
- Scope 6 DHCP: `.worktrees/prep-dhcp` HEAD `96361fbf`, ada perubahan tak dikomit di `tests/service.rs`. Tes baru compile setelah perbaikan tipe vector; Go oracle 11,75s, opsi/hostname tests dilaporkan PASS; satu tes config request beda hanya karena route lookup host (`netlinkrib permission denied` vs interface tidak ditemukan) dan namespace/Docker tidak tersedia. Fuzz 600s berhenti pada 53,14s dengan beda nyata: Go menulis raw Ethernet DHCPDISCOVER untuk MAC `02:00:00:00:00:02`, Rust menghilangkan write/payload. A2 sedang menambah tes dan memperbaiki; tidak ada hasil fuzz PASS terbaru.
- Scope 5 transport: `.worktrees/s3-dnsproxy` HEAD `8ee71dd1`, bersih. Live code sudah memakai `LazyEndpoint` (binding pada koneksi pertama), tes constructor socketless ada, dan DoQ ALPN/malformed stamp fixes sudah masuk. A3 sedang menyelidiki flakiness `plain_proxy_go`; peta Go masih kurang bootstrap timeout, DoT race/pool reconnect/deadline/bootstrap/invalid bootstrap, dan QUIC truncated request. Full fuzz/review/gates tetap perlu diverifikasi.
- Scope 7 filtering: `.worktrees/prep-runtime` merge `rust-rewrite` pada `14582d68`, bersih. A4 mengonfirmasi RSS likely memerlukan perubahan API/storage di `agh-urlfilter` (di luar crate yang ditugaskan), dan menemukan cancellation/race pada `set_url` plus stale engine overwrite antara build generasi. Fokus Scope 7 menutup state races, memetakan dependency lintas crate dan mengukur; jangan edit agh-urlfilter atau agh-dnsforward dari worktree ini. Belum ada Cargo/benchmark terbaru; target RSS tidak boleh lebih besar dari Go.
- Scope 9 `.worktrees/s1-json` HEAD `96fa4da9`, parsial dan saat ini tanpa penulis aktif. Handoff menyebut focused test historis 14 querylog + 10 stats; Rust test `older_than` between-row belum dikompilasi, HTTP model dan Go-test map belum lengkap, review/fuzz/workspace/aarch64 belum ada. `Cargo.lock` di branch itu dirty harus direkonsiliasi koordinator.
- Scope 8, branch `s1-base`, WIP source commit `884b3370` dan evidence/map commit `5b5810cc`; lock entry dikomit di `2b7c7652`. fmt, focused tests (15 unit + 6 identity + 3 IP set + 7 storage), clippy `-D warnings`, aarch64, dan Go client oracle (2.172s) PASS untuk source terkini. Review findings close blocking dan dial first address sudah diperbaiki. IpSet core belum punya adapter Linux netfilter; fuzz/differential, full Go map, adapter, dan review ulang masih terbuka. Workspace gate terblokir oleh loopback/UID map.
- Scope 10 tetap tanpa implementasi Rust. Worktree `.worktrees/s1-os` berisi 11 fixed Go oracle cases dan scaffold test-first (checkpoint `c2f4d14b`); oracle PASS, focused Cargo merah belum dibuktikan. Lanjutkan setelah Scope 9 checkpoint.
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
- Filtering route oracle (safe browsing, parental, rewrite) finished
  2026-12-28: the missing `filtering_routes_overlay.go.overlay` was written, 28
  unique case IDs are asserted exact-once, and the runner now also selects the
  two `_HandleRewriteHTTP*` tests. `go run ./rust/oracle/home/profile_oracle.go`
  with fresh `GOCACHE`/`TMPDIR` under `rust/target` exited 0. Not yet reviewed.
  Per-route coverage table: `rust/spec/home.md`.

## Stop checkpoint 2026-12-27 (pengguna meminta handoff karena limit)

- Main worktree `rust-rewrite` berada di `515161c5`; cek live git sebelum melanjutkan karena bagian Posisi live di atas memuat snapshot lama.
- Semua tiga subagent lama sudah di-interrupt. Pemeriksaan proses terakhir tidak menunjukkan Cargo/Rust/Go oracle yang berjalan.
- `s3-dnsproxy` commit `dbee7b5` mencatat dua rerun koordinator (DoQ fake recovery 1/1 dan DoH3 decoder boundary 1/1); scope transport masih partial.
- `s-bbolt` commit `e0923ea` mencatat percobaan `cargo test --workspace` yang dihentikan sebelum exit code final tercatat. Output parsial tidak boleh disebut workspace PASS.
- `s1-os` commit `07ac684` menyimpan WIP 28-case filtering route Go oracle yang belum dijalankan atau direview.
- Daftar worktree/HEAD, bukti terakhir, blocker, dan instruksi tiga slot agen ada di `rust/PROMPT-HANDOFF-NEXT.md`.
- `rust/REPORT.md` belum menunjukkan semua syarat PROMPT.md §9; tidak ada klaim proyek selesai.
