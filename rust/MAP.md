# Peta port

Tujuan: core AdGuard Home dalam Rust dengan perilaku sama, DNS lebih cepat, RAM lebih kecil. `client_v2` tidak disentuh. Keputusan: `DECISIONS.md`. Pembagian agen: `../../PROMPT-LANJUT.md`.

| # | Scope | Crate | Status 2026-12-28 | Agen |
|---|---|---|---|---|
| 0 | Pembanding | `oracle/` | di `rust-rewrite` | R1 (sisa skenario) |
| 1 | Dasar | `agh-base`, `agh-json`, `agh-os` | di `rust-rewrite` | - |
| 1b | Codec DNS | `agh-dnsmsg` | di `rust-rewrite` | - |
| 2 | Mesin filter | `agh-urlfilter` | di `rust-rewrite`; worktree `s2-urlfilter` commit `014f965c` melaporkan test 5.866/0, fmt/clippy/aarch64 dan 5 putaran ukur memori PASS; belum diverifikasi koordinator/review/merge | A1 (berikutnya Scope 5) |
| 3 | Proxy DNS dasar | `agh-dnsproxy` | di `rust-rewrite` | - |
| 3b | bbolt | `agh-bbolt` | `.worktrees/s-bbolt` test WIP `4144539c` adds Go-readable sparse 512 MiB bucket-value fixture; Go oracle passes. Coordinator exact test RED: child tries 536,870,912-byte allocation and SIGABRT under 256 MiB cap. Bucket-header/inline fix now has Cargo lane; all final gates, independent review and fresh 600s fuzz after fix remain open; not merged |
| M1 | Irisan dan benchmark | `agh-slice` | LULUS | - |
| 4 | Config | `agh-config` | `.worktrees/s2-urlfilter` HEAD `bfc476ca`: test-first v1/v2 legacy-file regression and Go baseline PASS (selected 8 migration subtests); ADR-016/HANDOFF and map corrected. Rust RED/GREEN, parser fuzz, crate gates and independent review remain open; no production change claimed |
| 4 | Net, user | `agh-net`, `agh-user` | WIP belum di-merge/review; branch `s5-dnscrypt`, head `76466e2e`, working tree bersih; full gate/review belum terbukti | - |
| 5 | DNS terenkripsi | `agh-dnsproxy`, `agh-dnscrypt` | DNSProxy `.worktrees/s3-dnsproxy` `b54f68e8`: package/fmt/clippy coordinator PASS; AArch64 blocked by missing GCC, full integration open. DNSCrypt `.worktrees/s5-dnscrypt` HEAD `2576ec92` adds IPv6 source/wire regression; coordinator Go oracle now passes in isolated rootless namespace, but Rust tests, final gates, review and fresh 600 s UDP/TCP fuzz are pending |
| 6 | DHCP | `agh-dhcp` | `.worktrees/prep-dhcp` HEAD `33109720`: coordinator Go baseline, all-targets (7+42+15), fmt, clippy and AArch64 PASS; coordinator differential fuzz PASS 603.97 s, seed `2026160951`, 11,400 sequences / 396,106 steps / 193,525 writes / 0 Go panics / 0 differences. veth DHCPv4/v6 uses ports 67/547 and remains permission-blocked under §11 |
| 7 | Filtering | `agh-filtering` | `.worktrees/prep-runtime` HEAD `2420e295`: deterministic replay uses the same generator as normal fuzz; independent review found no P1/P2, P3 notes runtime port/temp strings vary. Hook tests, exact sequence 185 and fresh 600 s fuzz remain to be run; parser/check_host, memory and full gates still open | review/fuzz queued |
| 8 | Klien | `agh-client` | Main contains earlier `agh-client`; source fix `f93cd819` and public-path panic-order test WIP `60726edd` remain only in `.worktrees/prep-dhcp`. Go oracle 6/6 passed; latest test follow-up invokes public `update_dhcp()`. Exact RED and production fix await the bbolt Cargo lane; independent re-review and final gates/fuzz remain open |
| 9 | Log dan statistik | `agh-querylog`, `agh-stats` | `.worktrees/s1-json` source/test `a6c81e47`, docs HEAD `160f1eaf`: coordinator all-targets PASS (13 querylog + 9 stats); independent review found only stale map/HANDOFF text, now corrected. Fuzz 600 s, fmt/clippy/AArch64 and integration remain open | gates queued |
| 10 | Pipeline DNS | `agh-dnsforward` | Implementasi sudah ada di `.worktrees/s1-os`, WIP test-only commit `749d2286` menambah trailing-slash ClientID cases; Go/Cargo belum dijalankan untuk tes baru. Agen melaporkan crate/fuzz PASS sebelum perubahan test, belum diverifikasi koordinator. Review menemukan `rust/MAP.md`/Go-test map stale, path ClientID DoH dan timeout/cancel coverage masih perlu ditutup | A4 (WIP) |
| 11 | Sistem | `agh-sys` | di `rust-rewrite` | - |
| 12 | Web dan API | `agh-home` | Rust crate belum ada. `.worktrees/prep-config` has route oracle/app-cases through commit `4ca78466`; the missing Go middleware `cache-control` assertion is fixed. Go tests and app replay remain unrun; first-run install transition remains explicitly unproven | prep only |
| 13 | Integrasi | semua | terbuka | semua |

Di luar lingkup: `internal/next`, `scripts/`, Windows, macOS, BSD.

## Resume koordinator 2026-12-28

Instruksi pengguna terbaru: tepat 3 subagent aktif; instruksi lima agen dalam dokumen historis tidak berlaku untuk run ini. Worktree bersih saat resume, HEAD utama `5d35b744`.

| Aktif | Worktree | Tugas |
|---|---|---|
| 1 | `prep-dhcp` | Jalankan regresi DHCPv6 baru, perbaiki mismatch live-Go, lalu fuzz 600 detik setelah perubahan terakhir. |
| 2 | `s-bbolt` | Verifikasi oracle/test sparse overflow dan perbaiki risiko alokasi tanpa menolak format yang Go baca. |
| 3 | `s5-dnscrypt` | Tambah fuzz UDP ke loop timed, tutup kasus Go-map yang bisa dijangkau, lalu jalankan fuzz 600 detik. |

Gate awal setelah stop: exit 101 (156 lulus, 7 gagal, 1 ignored, 16 suite); 7 kegagalan DNSCrypt socket/listener `Operation not permitted` di sandbox standar. Bukti lengkap ada di `REPORT.md`; gate belum PASS.

## Posisi live setelah verifikasi koordinator 2026-12-28

| Scope | Worktree/commit | Bukti terbaru dan sisa |
|---|---|---|
| 3b bbolt | `s-bbolt` `59b86762` | New sparse unrelated-value regression Go oracle coordinator PASS; Rust RED confirms 536,870,930-byte allocation/child abort. P2 lazy-read fix is in progress; GREEN, final gates, post-fix fuzz and independent re-review remain open. |
| 5 DNSCrypt | `s5-dnscrypt` `d63fc2c9` | UDP masuk ke loop fuzz timed; reviewer menemukan wrapper error konteks DNSProxy ganda. Fuzz 600 detik berjalan; merge ditahan sampai campaign dan regresi helper wrapper selesai. |
| 5 DNSProxy integrasi | `s3-dnsproxy` `d629b267` | Penulis membuat tes helper RED→GREEN untuk memastikan wrapper tidak mengulang konteks `fetching cert:` dan `exchanging: decrypting response:`. Jalur lintas-crate penuh menunggu merge DNSCrypt. |
| 6 DHCP | `prep-dhcp` `33109720` | Koordinator rerun static lease SOLICIT/REQUEST dan dynamic lease lookup expiry/absence: PASS 1/1 masing-masing. Fuzz 600 detik, package gates, dan veth UDP 67/547 masih open/blocked §11. |
| 7 filtering | `prep-runtime` `f03f2932` | Pre-hook coordinator operations fuzz PASS 601.70 s/357 sequences/28,560 ops/0 mismatch; author run on same seed failed at sequence 185. New optional sequence replay hook is unverified and makes a fresh 600 s run necessary; investigate async race, rerun parser/check_host, review, memory rounds and final gates. |
| 9 querylog/stats | `s1-json` `449cc71b` | Koordinator all-targets PASS 13 + 9 tests; P2 review re-check PASS. 600 s fuzz, fmt/clippy/AArch64, integration and full workspace remain open. |

Snapshot historis ini memiliki tiga agen aktif: filtering, DNSProxy wrapper fix, dan DNSCrypt fuzz. Klaim PASS tetap harus dijalankan ulang koordinator; lihat bagian continuation paling bawah untuk slot yang aktif sekarang.

## Update live koordinator 2026-12-28

| Item | Status terbaru |
|---|---|
| DNSCrypt fuzz dan crate gate | Koordinator rerun 619,42 s / 0 beda; all-targets 32 unit + 6 oracle; fmt, clippy, AArch64 PASS. DNSCrypt commit belum digabung sambil P1 integrasi lintas crate diselesaikan. |
| Scope 2 review | Independent read-only review PASS pada `014f965c` (worktree HEAD `5eab5657`); per-rule synthetic memory arithmetic benar. Final multi-scenario coordinator benchmark masih terbuka. |
| Scope 7 review | Independent read-only review PASS pada `9b50959e`; commit tests/docs only. Fresh coordinator fuzz, RSS, AArch64 and workspace gates remain open. |
| DHCP review | Independent read-only review PASS pada `eb4f72fe` + `c8e0ed28`; coordinator’s exact ORO test passed earlier. 600s coordinator fuzz and low-port veth approval still open. |
| bbolt | Review menemukan P1 alokasi gap untuk non-empty leaf dengan offset jauh; author menambah fixture Go-valid dan bounded child sebelum fix. |
| DNSProxy wrappers | Reviewer menemukan error context fetch/decrypt terbungkus ganda. Direct helper RED→GREEN dan full cross-crate integration masih open. |

Slot aktif saat pembaruan ini: author bbolt P1, author DNSProxy wrapper, reviewer DNSForward. Semua syarat PROMPT.md §9 tetap terbuka sampai bukti lengkap terkumpul.

## Perubahan status terbaru 2026-12-28

| Scope | Bukti/finding terbaru |
|---|---|
| 3b bbolt | Koordinator mengulang `8a04fb33`: 29 lulus (9 unit, 16 DB, 4 gob), 1 ignored; fmt/clippy/AArch64 lulus. 600s campaign dihentikan exit 130 saat P2 overlap valid ditemukan. P2 author fix berjalan. |
| 5 DNSProxy | Direct error-wrapper tests masih menunggu compile/RED; author berada di `s3-dnsproxy`. Jalur full cross-crate setelah DNSCrypt merge masih open. |
| 10 DNSForward | Review menemukan extractor trailing slash tidak cocok dengan unit expectation dan listener case menggunakan path yang tidak ada pada default Go route. Author bekerja di worktree `s1-os`; route parity dan test-first fix terbuka. |

Ketiga agen aktif: bbolt P2 author, DNSProxy wrapper author, DNSForward author. Gate workspace dan seluruh sisa PROMPT.md §9 belum selesai.

## Bbolt P2 closeout evidence (merge still pending)

| Check | Coordinator result on `c55f730e` |
|---|---|
| `agh-bbolt --all-targets` | 9 unit + 17 DB + 4 gob passed, 1 ignored, 0 failed; includes overlapping-range fixture, far-offset sparse child, empty overflow child, and 17 MiB page. |
| Differential smoke | DB 3 files/2,821 script lines/0 differences; gob 72,667 streams/0 differences. |
| Final DB fuzz | 603.90 s, seed `2026122601`, 530 files/1,118,417 script lines, 0 differences. |
| fmt / clippy / AArch64 | All passed on the final source. |

The scope remains unmerged until independent review and integrated workspace verification. Current agents are on DNSProxy wrapper, Scope4 user parity, and a read-only review of this bbolt fix.

## New review blockers and verification 2026-12-28

| Scope | Status |
|---|---|
| 3b bbolt | P2 memory amplification found after `c55f730e`: overlapping value ranges are copied once per entry. Existing overlap fixture has only two 3 KB ranges. Author is adding a many-overlap bounded-memory regression and shared/lazy fix; 600s fuzz must be rerun after source changes. |
| 5 DNSProxy | `b54f68e8` wrapper helper tests RED→GREEN; coordinator all-targets and oracle pass in isolated loopback, fmt/clippy pass. AArch64 blocked on missing GCC. Independent review and full DNSCrypt integration are open. |
| 10 DNSForward | Author on existing `s1-os` confirmed Go routes use no trailing slash; Go’s slash unit test uses a custom matching route. Direct test/e2e changes and RED→GREEN still pending. |
| 4 `agh-user` | Two test-only changes are uncommitted in `s5-dnscrypt`; bbolt P2 work temporarily has priority. Cargo.lock remains coordinator-owned. |

Current active slots: bbolt allocation fix author, DNSProxy read-only reviewer, DNSForward author. Workspace gate and remaining PROMPT.md §9 items remain open.

## Live coordinator status 2026-12-28

| Item | Verified now |
|---|---|
| bbolt `a4048752` | All-targets 9 unit + 18 DB + 4 gob; 1 ignored. New repeated-overlap bounded memory test PASS. fmt/clippy/AArch64 PASS. Coordinator’s required final 600s fuzz is still running. |
| DNSProxy `b54f68e8` | Independent review PASS. Coordinator isolated all-targets: 14 lib, 10 behaviour, 10 oracle, 42 transports; 113 oracle scripts/0 diff. fmt/clippy PASS; AArch64 blocked on missing compiler. |
| Workspace gate log | Current retained log has seven DNSCrypt loopback permission failures and no `agh-slice`. Older ENOENT report is not reproduced in this log; exact historical source is under read-only investigation. |

Three active agents: Scope4 user author, Scope10 DNSForward author, and gate-log investigator. Do not start another Cargo task until the coordinator bbolt campaign exits.

## Latest verified resume state

- Scope 3b `agh-bbolt`: source `a4048752`, all-targets/fmt/clippy/AArch64 and 604.41 s differential fuzz verified by coordinator. Independent review has one remaining test-evidence request for actual repeated-overlap value bytes; not yet merged.
- Scope 10 `agh-dnsforward`: source `a05fff52`, coordinator all-targets and short fixed/random Go differential pass; fmt/clippy pass; AArch64 is blocked on missing cross GCC. Independent review pending.
- Scope 9 `agh-querylog`/`agh-stats`: reviewer found two P2 parity issues at `750ab4dc` in `s1-json` (transaction-open ordering can drop the previous stats unit; initial ignored-config JSON is `[]` versus Go `null`). Worktree was clean and fixes are not started.
- Active subagents: Scope4 user author, Scope8 client author, and read-only DNSForward reviewer. Cargo lane is released to Scope4; do not overlap other heavy builds. All top-level §9 criteria remain unproven.

- Scope10 follow-up review on `a05fff52` found P2 default-route mismatch: `/dns-query/kid/` reaches Rust DoH but is unmatched by Go's default `/dns-query/{ClientID}` route. Add route-aware handling and listener differential coverage. Fix is queued after Scope8. Scope2 review is active; Scope4 has the Cargo lane.
- Scope2 independent static review PASS at `5eab5657`, with no P1/P2. Reported fuzz and memory evidence remains unrerun by coordinator; final multi-scenario benchmark stays open. DNSForward P2 author has taken over the reviewer's slot on `.worktrees/s1-os`; Scope4 has Cargo during its bcrypt campaign.
- Scope8 `agh-client` at `c8e0ed28`: Go concurrency oracle 3/3 PASS for lease refresh serialization. Rust regression awaits RED run; source fix now takes the state lock before reading DHCP leases. Package verification awaits Cargo.
- Scope10 `agh-dnsforward`: Go baseline and new matched-route oracle pass; Rust behavior/listener RED tests are written. Source work awaits Cargo; default route must reject trailing slash and custom matched slash route must still extract ClientID.
- Scope4 `agh-user` commit `ddb09372`: coordinator all-targets (11/11), fmt, clippy, and AArch64 PASS. Coordinator 600 s bcrypt differential is active. Independent review pending; no merge or workspace gate claim.
- Scope4 review follow-up: no source mismatch found, but coverage only tests four CR/LF bytes, `bcrypt` dependency is unused, and Go-test map misses the test. Author is expanding all Go-valid counts and removing the dependency without Cargo. Current coordinator fuzz uses the old test binary; repeat fuzz after the follow-up commit.
- Coordinator final fuzz on `ddb09372` PASS: 601.41 s, 491,865 cases, 222,879 accepted, 0 mismatch. Scope4 review follow-ups remain open; DNSForward now has the Cargo lane for focused RED tests.
- Scope4 has Go-valid CR/LF bcrypt fixtures for all valid counts and removed unused direct `bcrypt`; no production source changed. Scope10 direct RED is proven; listener negative is blocked at loopback bind before assertion. Its source fix is in progress without Cargo.
- Scope4 follow-up commit `7d304d6d` is clean; tests and final gates remain open. Scope10 source is changed and now owns the Cargo lane for GREEN/package/fuzz verification. Scope8 stays paused from Cargo.

## Scope10 follow-up and active work (2026-12-28)

- `s1-os` HEAD `87ee56ec`: custom suffix route subtree fix. Go and Rust regression pass; RED `None` vs `Some("kid")`, exact GREEN 1/1, route group 5/5. Coordinator reran the new Go oracle PASS. Independent re-review returned MERGE. Author reports fmt/clippy PASS; package all-targets is blocked by loopback permission failures, AArch64 by missing GCC; no 600 s fuzz. Explicit matched-route API has no production caller until outer-router integration.
- Scope8 `agh-client` commit `f93cd81` has independent review MERGE; test deterministically asserts the state lock is held while reading DHCP leases. The Go concurrency test still uses a 2 s negative timeout and is described as supporting evidence, not the deterministic proof. Coordinator package/gate reruns remain open.
- bbolt `9a725804` is merged at root `d06edfb2`; independent review and coordinator all-targets/fmt/clippy/AArch64/fuzz all pass. Post-change fuzz: 600.33 s, 568 files, 1,203,868 script lines, 0 differences.
- Scope7's Go baseline passed all 6 packages inside an isolated namespace after ordinary host binds were denied. Rust parser, engine, and operation fuzz targets are mapped for fresh 600 s runs; no Rust build is active yet.
- Exactly three agents: Scope7 filtering author in `prep-runtime`, DHCP author in `prep-dhcp`, and Scope9 P2 author in `s1-json`. DNSCrypt test-only WIP is committed at `fc8ba86d`; its Rust gates and UDP fuzz await a later Cargo slot. Scope10 route follow-up is independently reviewed; outer-router wiring and full gates remain open.
- Feature counter result: `0/447` rows recorded as done; no overall LOC percentage is inferred from that empty matrix.
- Scope8 review found the original attempted-call signal plus 250 ms timeout could pass if the second thread was descheduled before entering the method. Author replaced the test synchronization with barriers; RED/GREEN and final independent review remain pending.

## Resume checkpoint 2026-12-28 20:05 +07

| Scope | Latest state at stop |
|---|---|
| 3b bbolt | Merged in root at `d06edfb2`; coordinator verified package gates and 600.33 s post-change differential fuzz. |
| 5 DNSCrypt | Test-only WIP `fc8ba86d`; new test and UDP fuzz not verified. |
| 5 DNSProxy | `b54f68e8`; prior review/all-targets/fmt/clippy evidence recorded, AArch64 blocked on missing cross GCC. |
| 6 DHCP | `.worktrees/prep-dhcp` HEAD `f93cd819`; ORO exact regression coordinator PASS 1/1; final fuzz and coordinator Go rerun remain open. |
| 7 filtering | `.worktrees/prep-runtime` HEAD `195e350b`; Go baseline and fuzz map recorded; Rust fuzz/package/benchmark evidence remains open. |
| 9 querylog/stats | `.worktrees/s1-json` WIP `8148a420`; latest tests/source changes unrun; stats begin-failure fix is not complete. |
| 10 DNSForward | `.worktrees/s1-os` HEAD `87ee56ec`; custom-route fix reviewed; full package, fuzz, and Scope12 outer-router wiring remain open. |

Main branch is clean at `6a44f365`. The interrupted full workspace run has no aggregate result. `features.py` is `0/447`; no §9 completion claim is made. Full stop record and resume instructions: [PROMPT-RESUME-2026-12-28.md](PROMPT-RESUME-2026-12-28.md).

## Review follow-up after resume

- Scope 9 commit `7f9409e` / docs `4ffcde2` has an independent P2 evidence finding: add Go-backed stats PUT `ignored:null` then GET coverage. Other reviewed source paths preserve nil vs explicit empty and begin the DB transaction before rotating current stats. Author is adding the missing test and map row; review and coordinator gates remain open.
- Scope 7 `check_host` 600 s campaign (seed `2026122802`) is currently the only active Cargo task. Scope 9 and DNSCrypt reviewer do not run Cargo during it.
- Main source branch is `rust-rewrite` at the latest committed report checkpoint. Full details and exact commands remain in `REPORT.md` and `PROMPT-RESUME-2026-12-28.md`.
- Newest lane state: Scope9 `.worktrees/s1-json` `a6c81e47` (test-only PUT-null→GET case; re-review/test pending); DHCP `.worktrees/prep-dhcp` `faa77fea` (test-only v6 lookup extension; exact test needs rerun); Scope7 `.worktrees/prep-runtime` `77c35578` (check_host 600 s campaign in progress). Root is `8986ad86`; no other Cargo may start during the Scope7 campaign.

## Coordinator continuation 2026-12-28 21:49 +07

- DHCP current `prep-dhcp` HEAD `33109720`: both exact new DHCPv6 tests rerun by coordinator and passed. Scope6 final 600 s fuzz, package gates, and low-port namespace test remain open/blocked as stated in `REPORT.md`.
- Scope9 test commit `a6c81e47` is coordinator-verified with 13 querylog and 9 stats tests passing; worktree HEAD `449cc71b` adds docs only. Fuzz 600 s and fmt/clippy/AArch64 remain open.
- Scope7 `prep-runtime` HEAD `8bbe3ac0`: operations fuzz seed `2026122803` is in progress; wait for its full 600 s result before any other Cargo command.
- Three active slots are Scope7 fuzz, Scope6 authoring the bbolt P2 fix, and Scope9 independently reviewing DHCP. Root is doing coordinator verification and keeping the proof report current. Root branch at start of this checkpoint: `184fbf02`.
- Bbolt reviewer on `s-bbolt` `9a725804` found P2: eager materialization of all distinct leaf key/value ranges can allocate an unrelated large sparse value for a small lookup. The prior repeated-identical-overlap test does not cover this. Scope6 agent is now authoring the bbolt follow-up; Scope9 agent is finishing DHCP review and will be asked for independent bbolt re-review after the author commit. `features.py` rerun remains 0/447.
- Bbolt author test-first commit `59b86762` adds the sparse 512 MiB unrelated-value case and bounded-child regression; coordinator Go oracle PASS and expected Rust RED are confirmed; production fix is in progress. Scope7 same-seed coordinator rerun finished 601.70 s with no mismatch; author failure at sequence 185 remains unresolved.
- Current result update: Scope7 coordinator exact-seed run PASS 601.70 s/357 sequences/28,560 ops/0 mismatch, but retain the author failure as an unresolved flake/race until independently explained; bbolt exact regression is confirmed RED and Go oracle coordinator PASS; Scope12 route spec is committed and its three missing oracle routes are active work.
- Scope7 author committed `f03f2932` adding a zero-based opt-in exact sequence replay hook and RNG pin tests; no Cargo run. The test hook and default fuzz need coordinator fmt/package/replay/600s verification on this commit. Independent review of Scope12 map `1818a4cd` completed PASS; Scope12 Go route-case authoring continues separately.
- Independent reviewer completed Scope12 map `1818a4cd`: PASS, no P1/P2; counts and named gaps align with `FEATURES.md`. This review covers only the committed static map, not uncommitted route cases or implementation.
- Coordinator replay-hook check on Scope7 `f03f2932`: env parser 1/1 PASS, RNG-state pin 1/1 FAIL (actual `b455ff675eafb382`, expected `8b19702ddf60ecc1`). The single-sequence invocation passing is not accepted as exact reproduction until the RNG skip path is validated; author is fixing test-only hook.
- Bbolt source commit `629cd9d1` is complete and author gates are reported PASS; post-fix fuzz is running. Coordinator still needs exact GREEN/all-targets/fmt/clippy/AArch64/fuzz reruns before merge. Scope12 Go oracle commit `0c1ebf86` contains the three route cases but has no Go test/app replay result yet.
- Active slots: bbolt author fuzz, Scope7 hook repair (no Cargo), DNSCrypt independent review. Root is coordinator. Do not start another Cargo job during bbolt fuzz.

## Current coordinator queue — 2026-12-28 23:45 +07

| Scope | Latest worktree | Current evidence | Next proof |
|---|---|---|---|
| 3b bbolt | `s-bbolt` `fab1f33a` | Author reports sparse bucket regression GREEN and package gates pass; independent review MERGE; fresh 600 s differential campaign is running. | Coordinator rerun, finish fuzz, then merge and workspace test. |
| 8 client | `prep-dhcp` `ae1b4875` | Source reorder clears DHCP before calling `Leases()`; public panic regression is present, but no Rust run yet. | Exact RED/GREEN, package gates and fuzz after bbolt releases Cargo. |
| 4 config | `s2-urlfilter` `47f95c4` | Go config + migration oracle rerun passes in isolated namespace; independent review MERGE; no Cargo run yet. | Exact RED/GREEN, migration package gates/fuzz and coordinator verification. |

Exactly three subagents remain active. Only bbolt currently owns the Cargo lane; Scope 8 and Scope 4 do no parallel Rust build. Root reruns all claimed PASS results before merge.

## Coordinator state after bbolt merge — 2026-12-29 00:17 +07

| Scope | Latest state | Proof still open |
|---|---|---|
| 3b bbolt | Merged as `e66b4bc5`; coordinator oracle, exact regression, all-targets, workspace fmt/clippy, and 603.75 s fuzz pass. | Workspace AArch64 blocked by absent cross GCC; overall workspace test blocked only at nested `agh-sys` rootlesskit UID map. |
| 8 client | `prep-dhcp` `ae1b4875`, source-order fix; reviewer MERGE. | Coordinator RED/GREEN, package gates and fuzz. |
| 4 config | `s2-urlfilter` `47f95c4`, Go baseline and reviewer MERGE. | Coordinator RED/GREEN, package gates and fuzz. |
| 5 DNSCrypt | `s5-dnscrypt` `2576ec92`; P2 review says IPv6 bind test does not exercise wildcard source selection. | Go-backed wildcard loopback-namespace case, exact RED/GREEN, final gates and 600 s fuzz. |
| 7 filtering | `prep-runtime` `aaf394a7` docs-only on top of `2420e295`. | Reproduce/explain sequence 185, run replay and three 600 s campaigns, then gates/review. |

Three active agent roles: Scope 8 author, Scope 5 author, Scope 7 author/reviewer. Root owns Cargo until the next lane release. No §9 completion claim.

### Active agent state — 2026-12-29 00:19 +07

| Scope | Latest commit | Result just added | Awaiting |
|---|---|---|---|
| 8 client | `ae1b4875` | Independent source/test review MERGE. | Author RED/GREEN and package gate in current Cargo lane. |
| 5 DNSCrypt | `977b5d10` | Go wildcard-safety RED/GREEN passes in isolated loopback namespace. | Independent review, Rust regression/gates, 600 s fuzz. |
| 7 filtering | `aaf394a7` | Static audit only; sequence-185 mismatch remains unproven, with no payload. | Replay/fuzz/gates when Cargo is released. |
| 4 config | `47f95c4` | Go baseline and review MERGE. | Exact Rust RED/GREEN and gates after Scope 8. |

## Latest stop checkpoint (after agents stopped)

| Scope | Current worktree / commit | Current status | Next action |
|---|---|---|---|
| 0 harness | root `rust-rewrite` `c6ace9d0` | `features.py` is 1/447; bbolt proof is merged. | Keep feature rows tied to concrete current tests; update as coordinator proves each row. |
| 1, 1b, 11 | main branch; existing crates | Previously merged foundations. | Read each crate HANDOFF; revalidate only stale/post-change claims. |
| 2 | `.worktrees/s2-urlfilter` `78a58ce7` | URLFilter work shares this branch with Scope4 config. | Inspect `agh-urlfilter/HANDOFF.md`; finish open review, memory, fuzz and performance proofs. |
| 3 | `.worktrees/s3-dnsproxy` `b54f68e8` | Unmerged DNSProxy base; full integration/gates remain open. | Read crate HANDOFF, then complete coordinator checks and independent review. |
| 3b | merged `e66b4bc5` | Coordinator bbolt tests and 603.75 s fuzz PASS. | Preserve evidence; AArch64/workspace blockers are recorded. |
| 4 | `.worktrees/s2-urlfilter` `78a58ce7`; `.worktrees/prep-config` `4ca78466` | Config mapping/oracle work; current Rust RED/GREEN not done. | Run exact historical-helper RED, restore current source, prove GREEN, then gates/fuzz. |
| 5 | `.worktrees/s5-dnscrypt` `d5cc21bf`; DNSProxy `s3-dnsproxy` | DNSCrypt FQDN fixture WIP saved. Agent's package/workspace/lint/AArch64 claims are not coordinator-verified; 600 s fuzz stopped at ~5 min, exit 130. | Coordinator rerun claimed passes and fresh full 600 s UDP/TCP fuzz; review independently. Continue encrypted transports. |
| 6, 8 | `.worktrees/prep-dhcp` `c36863ac` | Intentional RED-order WIP; no test on current commit. Last committed source fix is `ae1b4875`. | Prove exact RED, restore Go ordering, prove GREEN, coordinator gates/fuzz. DHCP namespace/veth remains open. |
| 7 | `.worktrees/prep-runtime` `068a3630` | New unload test/map only, unrun; sequence 185 unresolved. | Verify test when Cargo lane opens; resolve replay from evidence, no speculative source fix. |
| 9 | `.worktrees/s1-json` `160f1eaf` | Querylog/stats work exists but current gates/fuzz remain open. | Use each crate HANDOFF and coordinator-rerun current commit. |
| 10 | `.worktrees/s1-os` `87ee56ec` | Custom ClientID route fix reviewed; outer-router wiring remains open. | Wire matched-route info in Scope12, then rerun listener/package/fuzz gates. |
| 12 | `.worktrees/s-sys` `5b05a280` | Root WIP HTTP foundation. Go oracle passed; current Rust tests after final changes unrun. | Continue the full home/auth/API/runtime/app rewrite and close review findings in crate HANDOFF. |
| 13 | all scopes | Open. | Finish replay, protocol million-query diff, Playwright, DHCP, 1-hour parser fuzz, 2-hour soak, audits, and performance per §9. |

### CodeGraph map status

CodeGraph was used to trace Scope12 Go middleware/handler flow and to inspect key DHCP, client/querylog, DNSForward and filtering symbols. This is not yet a complete inventory of every in-scope Go file or test. The Go→Rust mapping remains partial: `internal/home:web.initHandlers` maps partly to `agh-home::{web, http::mux, http::files}`; body-limit functions map to `web::body_limit` and `http::server::convert`; `internal/aghhttp` maps to `agh-home::aghhttp`; DHCP `Interface`/`DHCPServer`, client `Storage`, querylog `QueryLog`, and filtering `DNSFilter` have candidate Rust crates, but each still needs full symbol/test mapping and current branch verification. See [PROMPT-NEXT-AI.md](PROMPT-NEXT-AI.md) for the required complete CodeGraph inventory procedure.

All previous snapshots above are historical. Recheck every worktree with Git before using any older branch tip or active-agent assignment.
