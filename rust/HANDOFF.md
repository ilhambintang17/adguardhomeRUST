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

## Stop checkpoint 2026-12-27 (pengguna meminta handoff karena limit)

- Main worktree `rust-rewrite` berada di `515161c5`; cek live git sebelum melanjutkan karena bagian Posisi live di atas memuat snapshot lama.
- Semua tiga subagent lama sudah di-interrupt. Pemeriksaan proses terakhir tidak menunjukkan Cargo/Rust/Go oracle yang berjalan.
- `s3-dnsproxy` commit `dbee7b5` mencatat dua rerun koordinator (DoQ fake recovery 1/1 dan DoH3 decoder boundary 1/1); scope transport masih partial.
- `s-bbolt` commit `e0923ea` mencatat percobaan `cargo test --workspace` yang dihentikan sebelum exit code final tercatat. Output parsial tidak boleh disebut workspace PASS.
- `s1-os` commit `07ac684` menyimpan WIP 28-case filtering route Go oracle yang belum dijalankan atau direview.
- Daftar worktree/HEAD, bukti terakhir, blocker, dan instruksi tiga slot agen ada di `rust/PROMPT-HANDOFF-NEXT.md`.
- `rust/REPORT.md` belum menunjukkan semua syarat PROMPT.md §9; tidak ada klaim proyek selesai.

## Gate rerun 2026-12-28

- Perintah pertama setelah pemeriksaan git: `RUSTUP_TOOLCHAIN=1.97 CARGO_BUILD_JOBS=2 sh rust/tools/slot.sh sh rust/tools/gate.sh`; hasil exit `101`, tanpa flag skip.
- Satu kegagalan yang tercatat: `agh-slice::tests::same_replies_as_goslice` panik di `crates/agh-slice/tests/parity.rs:178` saat `Command::spawn().unwrap()` menerima `ENOENT`. Tidak ada beda DNS yang dilaporkan. Ringkasan gate tidak menghitung hasil karena `grep` menganggap `rust/target/coord/test.log` file biner.
- Rerun fokus memakai `cargo test --offline --manifest-path rust/Cargo.toml -p agh-slice --test parity same_replies_as_goslice -- --exact` tidak menghasilkan output baru setelah lebih dari 90 detik; dihentikan koordinator dengan exit 130. Hasil fokus tidak diketahui. Investigasi belum ditutup.
- Sinkronisasi `prep-dhcp` dengan `rust-rewrite` menghasilkan merge `bf4a0bc1`; konflik Cargo.lock diambil dari main dan Cargo metadata offline menambahkan entry agh-dhcp. Branch bersih setelah merge.
- Runtime ini melaporkan 4 slot total termasuk koordinator (maksimum 3 subagent aktif). Tiga agen dipakai untuk DHCP, filtering, dan dnsforward; DNSCrypt/agh-home berada di antrean dan slot harus diisi ulang saat tersedia.

## Resume 2026-12-28: koreksi gate dan gelombang lanjutan

- Scope 6 DHCP, `.worktrees/prep-dhcp`, latest WIP `7def40ad`: koordinator reran suite before the unrun v6 regression, 7 unit + 42 database + 12 service + 0 doc tests PASS in rootless namespace. The empty DHCPv4 option 82 fix has an exact RED→GREEN regression. The post-fix fuzz then found a DHCPv6 mismatch after 170.75 s (batch `2026160951..2026161000`, case 2, step 18); `duplicate_v6_option_request_lists_are_merged_like_go` contains the exact 81-byte request but was not run. No 600 s post-final-change PASS exists. Fmt/clippy/aarch64 pass claims are agent-run and predate that new test. DHCPv4/v6 veth tests remain open.
- Scope 7 filtering, `.worktrees/prep-runtime`, latest docs WIP `508b9f06` after source/test commit `3226fe41`: agent-run 600 s urlfilter/filtering fuzz, package and clippy evidence are documented as unverified by the coordinator. Independent Scope 7 review and RSS/benchmark remain open; aarch64 lacks cross compiler/sysroot; workspace fmt still flags `agh-urlfilter/tests/oracle.rs:1600`.
- Scope 10 DNSForward, `.worktrees/s1-os`, latest docs WIP `8a0976cd` after test-only commit `749d2286`: two trailing-slash DoH ClientID tests were added but not run and no production behavior changed. Existing package/fuzz results are agent-run only. Review identified stale maps and timeout/cancel gaps; workspace gate was blocked by UID map, aarch64 by missing GCC.
- Scope 5 DNSCrypt, `.worktrees/s5-dnscrypt`, latest WIP docs `01f4c6a2`: coordinator's 625.07 s hostile run has zero differences for its TCP/time-loop cases, but UDP received only 40 fixed probes per construction; UDP timed fuzz remains open. Map is 20 mapped / 6 partial / 1 N/A by author audit; Go/Cargo baselines for the newly listed cases were not run. Prior PASS does not close crate/workspace gates.
- Scope 3b bbolt, `.worktrees/s-bbolt`, WIP `b07a4744` adds a Go sparse-file oracle and constrained-child regression for huge overflow spans. No Go or Rust test was run and no production fix is present; review's possible unbounded allocation remains open.
- The workspace gate log remains 334 passed / 8 failed / 1 ignored / 34 suites; the two failures are `agh-dnscrypt --lib` loopback permission and `agh-slice::same_replies_as_goslice` spawn ENOENT. A4 could not identify the missing executable from the retained log; `strace` of the focused parity test is the next diagnostic. The rootless `uid_map` gate failure was separately observed in the DNSForward worktree.
- Stop checkpoint: main `rust-rewrite` is at `b2395f5b` before this final stop-doc commit. All three subagents were interrupted; `ps` showed no Cargo, rustc, Go test or fuzz process. Worktrees were saved with WIP/docs commits above; none of these scopes is merged based on this checkpoint. Four runtime slots include the coordinator, so at most three subagents can run concurrently.

## Resume aktual koordinator 2026-12-28

- Root branch `rust-rewrite` HEAD `5d35b744`; root dan semua worktree bersih saat pemeriksaan. Tidak ada proses Cargo/Rust/Go/fuzz sebelum gate.
- Gate awal dijalankan sendirian tanpa skip: exit 101, 156 lulus / 7 gagal / 1 ignored / 16 suite. Semua 7 kegagalan berada pada tes listener/client TCP DNSCrypt dengan `Operation not permitted`. Log: `rust/target/coord/test.log`. Namespace preflight default juga ditolak; preflight namespace terisolasi dengan akses yang disetujui lulus. Jangan menyebut gate PASS; jalankan ulang setelah slot build bebas.
- Instruksi pengguna terbaru menetapkan tepat 3 subagent aktif dan mengesampingkan angka 5 pada prompt lama. Tiga agen aktif: DHCP di `prep-dhcp`, bbolt di `s-bbolt`, DNSCrypt di `s5-dnscrypt`.
- Tugas aktif: DHCP menjalankan dan memperbaiki regresi opsi DHCPv6 lalu fuzz 600 detik pasca-perubahan; bbolt membuktikan/memperbaiki alokasi sparse overflow tanpa batas format sembarang; DNSCrypt menambah fuzz UDP timed dan menutup kasus peta tes.
- Tidak ada scope baru yang digabung. Klaim PASS dari agen menunggu verifikasi koordinator; setelah agen selesai, alihkan slot ke review independen atau scope terbuka berikutnya.

## Resume koordinator 2026-12-28: posisi live terbaru

- Tiga slot aktif: Scope 7 filtering author di `.worktrees/prep-runtime`; writer integrasi DNSProxy di `.worktrees/s3-dnsproxy` untuk P1 wrapper error context; DNSCrypt author di `.worktrees/s5-dnscrypt` menjalankan UDP+TCP differential fuzz 600 detik. bbolt author telah selesai; hasil sparse test dan all-targets suite sudah dijalankan ulang koordinator, sementara fuzz 600 detik dan review bersih belum ada.
- DHCPv6 ORO regression lulus saat dijalankan ulang koordinator. Fuzz 600 detik hanya tercatat sebagai klaim agen sampai koordinator mengulanginya. DHCP veth tetap izin-blocked oleh port UDP 67/547 menurut PROMPT.md §11.
- Reviewer menemukan bahwa `agh-dnscrypt` kini menambah konteks Go pada error fetch dan decrypt, tetapi `agh-dnsproxy` menambahnya sekali lagi. Tes langsung helper DNSProxy membuktikan teks Go persis sebelum merge; verifikasi jalur lintas-crate penuh dilakukan setelah commit DNSCrypt tersedia pada branch integrasi.
- Tidak ada scope baru yang digabung. Pertahankan tepat tiga subagent aktif, isi slot begitu satu selesai, dan verifikasi ulang semua klaim PASS sebagai koordinator.

## Update verifikasi terbaru 2026-12-28

- Koordinator menjalankan ulang DNSCrypt 600 s: 619,42 s, 26.128 TCP packets, 3.266 UDP probes, 3.266 client cases, 0 beda. Koordinator juga menjalankan crate all-targets: 32 unit + 6 oracle lulus; `fmt`, clippy `-D warnings`, dan check AArch64 lulus.
- Review read-only Scope 7 (`9b50959e`), Scope 2 (`014f965c` pada branch HEAD `5eab5657`), dan DHCP (`eb4f72fe`, `c8e0ed28`) lulus. Review tersebut bukan pengganti rerun Cargo/fuzz/benchmark koordinator.
- Finding P1 bbolt leaf high-offset: jangan hanya ukur overflow span header. Tambahkan Go-readable sparse non-empty leaf dengan key kecil dekat offset 256 MiB di span 512 MiB; Rust harus membacanya tanpa materialisasi gap. Penulis oracle/test/fix aktif di `s-bbolt`.
- DNSProxy P1 wrapper error masih harus diuji dengan konteks publik DNSCrypt dan hasil Go persis; writer aktif di `s3-dnsproxy`. Full cross-crate integration baru dapat diuji setelah kedua branch disatukan.
- Tepat tiga slot aktif: author bbolt P1, author DNSProxy error wrapper, reviewer read-only DNSForward. DHCP veth tetap blocked izin UDP 67/547; workspace gate §9 belum lulus.

## Update 2026-12-28: tugas aktif dan blocker terbaru

- Koordinator telah mengulang bbolt all-targets (9 unit, 16 DB, 4 gob, 1 ignored), fmt, clippy dan AArch64 pada `8a04fb33`: semua lulus. Bbolt fuzz 600 s dihentikan dengan exit 130 ketika review menemukan P2; jangan menyebut hasil itu PASS.
- P2 bbolt: overlap antar slice key/value yang Go baca masih ditolak oleh pemeriksaan jumlah byte kumulatif. Reviewer menemukan bahwa validitas harus diperiksa per range, bukan hanya berdasarkan jumlah panjang. Penulis sedang menambah RED→GREEN fixture Go.
- DNSForward review menemukan extractor trailing slash P1 dan listener-route P2; writer kembali ke `.worktrees/s1-os`, bukan `.worktrees/prep-runtime` (cratenya tidak ada di sana). Cocokkan route tes dengan route default Go; unit test khusus trailing-slash harus memodelkan route pattern yang sama.
- Tepat tiga agen aktif: penulis bbolt P2, penulis wrapper DNSProxy, dan penulis DNSForward. Hanya bbolt menggunakan Cargo sekarang; penulis lain menahan build.

## Bbolt fix verification by coordinator 2026-12-28

- Commit `c55f730e` fixes P2 overlapping Go-valid leaf descriptor ranges. Go reads both bucket values; Rust regression was RED before the change and GREEN after.
- Coordinator final all-targets: 9 unit + 17 DB + 4 gob passed; 1 ignored. The 17 DB tests include far-offset sparse, overlapping ranges, and 17 MiB pages. Short differential: 3 files/2,821 lines/0 differences; gob 72,667 random streams/0 differences.
- Coordinator final `fmt --check`, clippy `-D warnings`, and AArch64 check: PASS. Coordinator final post-fix fuzz: 603.90s, seed `2026122601`, 530 files/1,118,417 script lines, 0 differences. Do not substitute the aborted intermediate run (exit 130).
- Independent review of the final bbolt fix is running. Full workspace gate and integration merge are also open.

## Follow-up after independent review 2026-12-28

- DNSProxy commit `b54f68e8` passed coordinator all-targets in direct isolated namespace: 14 lib, 10 behaviour, 10 oracle, 42 transports. The short oracle random phase was 113 scripts/0 differences. Coordinator fmt/clippy passed; AArch64 is blocked on missing `aarch64-linux-gnu-gcc`. Integration with DNSCrypt commit `d63fc2c9` remains untested until merge.
- A separate bbolt review found P2 allocation amplification: individually copied overlapping values can make retained vectors exceed file-span memory by orders of magnitude. The author is preparing a many-overlap Go-valid fixture and shared/lazy data representation. The prior c55 603.90s fuzz result is recorded but must be rerun after this source change.
- DNSForward author works on existing `.worktrees/s1-os`; route parity has been checked against Go. Scope4 user parity has two uncommitted tests only; no Cargo.lock edit has been made.
- Exactly three active tasks: bbolt amplification fix author, DNSProxy wrapper review, DNSForward author. Cargo lane is reserved for bbolt until it finishes focused tests; other authors hold builds.

## Coordinator follow-up 2026-12-28

- Final bbolt source is `a4048752`. Coordinator all-targets, fmt, clippy and AArch64 checks pass; final coordinator DB fuzz is running and not yet reportable.
- DNSProxy `b54f68e8` has reviewer PASS and coordinator package/oracle, fmt and clippy PASS. AArch64 is blocked by missing cross GCC; full d63 DNSCrypt integration still needs merge and test.
- Retained `rust/target/coord/test.log` contains only seven DNSCrypt socket denials and no `agh-slice`. The old report of an `agh-slice` ENOENT is not corroborated by this log; preserve it as unresolved historical evidence until a fresh gate reproduces it.

## Resume checkpoint: current coordinator state

- `s-bbolt` at `a4048752` has coordinator PASS for all-targets, fmt, clippy, AArch64, and final 604.41 s DB fuzz (551 files, 1,174,905 script lines, 0 diffs). Independent review found no source defect. Before merge, close the test-evidence gap by asserting the 1 MiB repeated-overlap value length and first/last bytes in the bounded 65,535-descriptor Rust child; its Go oracle already checks content.
- `s1-os` at `a05fff52`: coordinator all-targets PASS (1 unit, 28 behaviour, 4 listeners, 4 oracle), fixed/random differential smoke PASS (11 cases/47 queries; 908 random cases/5,980 queries/10 s; 0 diffs), fmt and clippy PASS. AArch64 check is blocked by absent `aarch64-linux-gnu-gcc`. Independent read-only review is underway.
- Scope9 `s1-json` HEAD `750ab4dc` is clean. Independent review reported two P2s: stats counter unit is swapped out before DB transaction open succeeds; initial querylog/stats ignored-config routes return `[]` where Go returns `null`. Test-first fixes and coordinator verification remain outstanding.
- Three active assignments: Scope4 user parity (Cargo lane released), Scope8 client implementation (static phase), and DNSForward review. Serialize Cargo work and keep the shared Cargo lock coordinator-owned.

- Latest Scope10 review adds a P2: trailing-slash DoH paths are accepted by the Rust listener despite not matching Go's default route. Fix route-aware dispatch and add the Go-backed listener negative case after the current Scope8 author task. Scope2 `agh-urlfilter` review is now active. The Scope4 Cargo lane is released; only its worktree lock includes `blowfish` until merge.
- Scope2 `agh-urlfilter` has independent static review PASS at clean `5eab5657`; no P1/P2 source issue. Fuzz and memory numbers in HANDOFF were not rerun by reviewer. DNSForward P2 author is now assigned to `.worktrees/s1-os`; Scope4 owns Cargo during its final bcrypt campaign.
- Scope8 `agh-client` has Go concurrency oracle 3/3 PASS for serialized DHCP lease refresh. Its Rust regression is written but not run; the author moved the state lock before lease lookup to prevent stale out-of-order refreshes. Source and package gates await Cargo.
- DNSForward Go baseline and new Go route oracle pass; Rust behavior/listener regressions are written but RED has not run. Keep the default route strict and accept trailing slash only through explicit matched-route semantics. Cargo is held by Scope4's 600 s bcrypt campaign.
- Scope4 coordinator reran commit `ddb09372`: `agh-user --all-targets` 11/11, fmt, clippy `-D warnings`, and AArch64 PASS. Coordinator bcrypt 600 s fuzz is running; author-reported 601.28 s result awaits coordinator rerun. Independent read-only review is active.
- Independent review of `ddb09372` found no source mismatch, but P2 follow-ups remain: add differential tests for all Go-valid CR/LF ignored-byte counts (0, 4, 8, 12, 16, 20), map the new test, and remove unused direct `bcrypt`. Coordinator's current 600 s process is on the prior built binary; re-run fuzz and gates after the follow-up commit.
- Coordinator post-commit fuzz on `ddb09372` passed 601.41 s (491,865 cases, 222,879 accepted, 0 mismatches). Cargo lane now goes to DNSForward's two focused RED tests; Scope4 and Scope8 remain paused from Cargo.
- Scope4 follow-up tests now have Go-verified accepted fixtures for all valid ignored-byte counts (0/4/8/12/16/20; salt lengths 16/13/10/7/4/1); direct unused `bcrypt` was removed. No source change; lock and final reruns await coordinator.
- DNSForward direct behavior RED is proven; listener assertion is blocked by sandbox loopback permissions. Author is implementing route-aware behavior with Cargo paused.
- Scope4 follow-up commit `7d304d6d` is clean and lock-synced; package test/fmt/clippy/AArch64 and 600s fuzz must be rerun. DNSForward has the Cargo lane after its source fix; Scope4 and Scope8 are paused from builds.

## Live resume after Scope10 route fix (2026-12-28)

- Root `rust-rewrite` was clean at `e7a015f2` before this checkpoint. Exactly three subagents are active.
- Scope10 DNSForward latest commit `87ee56ec` in `s1-os` fixes custom suffix subtree matching. The Go oracle and Rust regression passed; Rust RED was `None` vs `Some("kid")`, exact GREEN 1/1, route group 5/5. Coordinator reran the Go case with temporary `GOCACHE`: PASS. Independent re-review returned MERGE. `fmt`/clippy pass per author. Full all-targets is BLOCKED by loopback permissions (1 unit + 13 behavior pass, 19 behavior fail before assertions); AArch64 lacks `aarch64-linux-gnu-gcc`; no 600 s fuzz. Explicit matched-route API has no production caller until outer-router integration.
- Scope8 `agh-client` commit `f93cd81` is in `.worktrees/prep-dhcp`; worktree is clean and independent review returned MERGE. The owner reports deterministic RED/GREEN, Go oracle 3/3 plus full oracle 6/6, all-targets, fmt/clippy/AArch64 PASS. Coordinator rerun is still required. The Go test retains a 2 s negative timing window; deterministic lock-order proof is in the Rust unit test.
- Scope6 DHCP author is active on existing `prep-dhcp`, latest DHCP source `eb4f72fe`. The exact DHCPv6 mismatch regression exists; HANDOFF reports 601.32 s but coordinator rerun is required. Agent Go oracle reports 170 passed; coordinator rerun remains pending. Veth DHCPv4/v6 uses UDP 67/547 and is blocked on §11 permission.
- bbolt commit `9a725804` is merged into `rust-rewrite` at `d06edfb2`. Independent review returned MERGE. Coordinator all-targets passed (9 unit, 18 DB, 4 gob, 1 ignored), fmt/clippy/AArch64 passed, and post-change differential fuzz passed in 600.33 s (568 files, 1,203,868 script lines, seed `2026122601`, 0 differences).
- Scope7 filtering agent ran the Go oracle under an isolated user/network namespace after host loopback binding was denied; all 6 packages passed. Rust package/fuzz gates remain pending; parser, engine, and operation fuzz targets are mapped.
- Scope5 DNSCrypt test-only WIP is committed as `fc8ba86d` in `s5-dnscrypt`; its new Rust synthetic-certificate test, package gates and UDP 600 s fuzz remain unverified. Its author is currently doing Scope9 no-Cargo test/oracle prep.
- Current slots: Scope7 filtering author (`prep-runtime`), DHCP author (`prep-dhcp`), and Scope9 P2 author (`s1-json`). No full-workspace or §9 completion claim is made.
- `python3 rust/tools/features.py` currently reports `0/447` rows recorded done; this is an empty proof matrix, not a LOC-completion percentage.
- No new worktree was created. No full-workspace or §9 completion claim is made.

## Coordinator resume — current work (2026-12-28 22:53 +07)

- See the newest evidence and active blockers in `REPORT.md` under “Verifikasi koordinator terbaru”. The live map is in `MAP.md`; older checkpoints above are historical.
- Three subagents are active (plus coordinator): bbolt valid `NO_FREELIST` bounded-open fix; Scope 8 DHCP panic-order parity fix; DNSCrypt IPv6 delta review. Cargo is serialized: coordinator’s Scope 6 DHCP fuzz (`AGH_FUZZ_SECS=600`, seed `2026160951`, HEAD `33109720`) currently owns the build lane.
- Latest coordinator-verified bbolt source `629cd9d1` passes package gates and its sparse regression, but independent review found the untested `NO_FREELIST` open path; it is not ready to merge. DHCP all-targets and fmt/clippy/AArch64 pass on `33109720`; its 600 s result is pending. No full workspace gate or PROMPT.md §9 completion claim exists.

### Update 2026-12-28 23:01 +07

- Scope 6 coordinator fuzz is now PASS at 603.97 s (seed `2026160951`, 11,400 sequences, 396,106 steps, 193,525 writes, 0 panics, 0 differences). The Cargo lane moved to bbolt’s new `NO_FREELIST` regression; its Go oracle passes, but Rust RED and source fix remain pending.
- Local mirror `https://github.com/ilhambintang17/adguardhomeRUST.git` has all 15 local branches. Latest verified remote tips include `rust-rewrite` `a2d8c04d`, `prep-dhcp` `8067bc68`, and `s-bbolt` `49d2fdb3`; root will publish later commits after each worktree commits them.

### Update 2026-12-28 23:26 +07

- Mirror has since advanced through `rust-rewrite` `67f5b420`, `prep-dhcp` `60726edd`, `s-bbolt` `bb49e98a`, and `s2-urlfilter` `bfc476ca`; all local tags were also pushed. Verify again after each new commit.
- bbolt descriptor validation changed after its first 601.15 s fuzz. Author has a fresh 600 s campaign running on `bb49e98a`; coordinator must rerun the final source gates and fuzz after it completes.
- Scope 6 DHCP fuzz is PASS (603.97 s, 11,400 sequences, 396,106 steps, 193,525 writes, zero panics/differences). Scope 5 Go IPv6 oracle also passes in an isolated rootless namespace.

### Update 2026-12-28 23:34 +07

- Independent bbolt review found a second P2: `NO_FREELIST` traversal allocates full bucket values although Go reads only the bucket header (and inline node when needed). Coordinator stopped its candidate fuzz at exit 130 after the finding; no PASS is claimed. The lane is back with bbolt for a Go-readable bucket-valued large/sparse regression and bounded fix, then fresh author/coordinator fuzz and review.
- Three subagents are active: bbolt bucket-value fix author; Scope 8 client panic-order fix author; Scope 4 config legacy-file test author. Root keeps the sole Cargo lane serialized and updates the mirror after commits.

### Update 2026-12-28 23:40 +07

- Coordinator reproduced the bucket-value RED on `4144539c`: Go oracle PASS; bounded Rust child aborts trying to allocate 536,870,912 bytes. The author now owns the Cargo lane for the fix. Do not reuse the earlier 600.65 s fuzz as final evidence; new source requires a fresh 600 s differential run.

## Stop checkpoint 2026-12-28 20:05 +07

- All three subagents were stopped on user request. No Cargo/Rust/Go process remained. Root `rust-rewrite` is clean at `6a44f365`; bbolt is merged at `d06edfb2`.
- The post-merge full workspace test was interrupted with Ctrl-C (exit 130) while `agh-slice` parity was running. It has no aggregate result. Do not record it as pass or failure; rerun one complete workspace test when a build lane is free.
- Scope9 agent changes are saved as WIP `8148a420` in `.worktrees/s1-json`. New null-config parity cases and transaction-begin failure regression have not been run. The helper still rotates current stats before begin succeeds; finish this fix from the regression.
- Main proof counter remains `0/447`. Read [PROMPT-RESUME-2026-12-28.md](PROMPT-RESUME-2026-12-28.md) for exact worktree heads, source-specific prior evidence, blockers, and the three-slot resume plan. It overrides stale counts and assignments in `PROMPT-LANJUT.md`.

## Koordinator lanjut 2026-12-28 23:45 +07

- `s-bbolt` commit `fab1f33a`: author reports exact bounded bucket-value regression GREEN; all-targets 9+21+4 (1 ignored), fmt, clippy, and AArch64 pass. Coordinator has not rerun them. Fresh post-fix 600 s differential fuzz is running on frozen source; wait for final counts and exit status. Independent read-only review by the Scope 6 agent returned MERGE with no P1/P2/P3 finding. Root reruns remain required.
- `prep-dhcp` Scope 8 commit `ae1b4875`: source now clears the DHCP source before provider `Leases()`, matching Go. The committed test calls public `update_dhcp()` using a panic provider. No Rust test/gate has run on this source; prove RED/GREEN and gates after bbolt releases Cargo.
- `s2-urlfilter` Scope 4 latest `47f95c4` preserves Go `remaining_legacy_files` through the migration oracle only. Coordinator Go rerun of `rust/oracle/config` and `internal/configmigrate` passed in isolated namespace (1.926 s / 0.132 s); independent review returned MERGE. No Rust test was run yet; author keeps the Cargo lane clear.
- Root branch still needs a report update after coordinator reruns. Do not claim §9 completion before integration and workspace verification.

## Koordinator setelah merge bbolt — 2026-12-29 00:17 +07

- Bbolt sudah tergabung di root `e66b4bc5`. Koordinator mengulang oracle Go (6 tes), regresi bucket sparse (harness induk + child 256 MiB), dan `--all-targets` (9 unit + 21 DB + 4 gob, 1 ignored); semua PASS. `cargo fmt --all -- --check` dan workspace Clippy `-D warnings` PASS. Fuzz final koordinator PASS 603.75 s, seed `2026122601`, 510 file, 1,075,917 baris skrip, 0 beda.
- Tes workspace penuh tetap gagal di satu tes `agh-sys/tests/service.rs`: rootlesskit perlu mapping UID bertingkat yang ditolak `newuidmap`/kernel. Dua jalur (outer namespace, lalu host user dengan loopback permission) sudah dicoba tanpa skip. Docker daemon tidak tersedia. Jangan set `AGH_SKIP_NAMESPACE_TESTS`.
- Workspace AArch64 check memerlukan `aarch64-linux-gnu-gcc`, yang belum terpasang. Minta izin sesuai PROMPT.md §11 sebelum memasang tool sistem.
- Scope8 `ae1b4875` dan Scope4 `47f95c4` sudah review MERGE tetapi Cargo RED/GREEN belum dijalankan. Scope5 sedang menambah tes wildcard IPv6 dalam namespace loopback untuk menutup temuan P2. Scope7 masih harus membuktikan/mengurai mismatch sequence 185; payload author run hilang.
- Baris bukti saat ini 1/447 (`file:stats.db`); full DNS/app replay, migrasi dua arah, Playwright, DHCP namespace, parser fuzz 1 jam, soak 2 jam, cargo deny/audit, performance, dan binary mandiri tetap belum terbukti.

### Antrean 2026-12-29 00:19 +07

- Scope 8 `prep-dhcp` `ae1b4875` sekarang memegang slot Cargo untuk RED/GREEN, test package, lint dan AArch64; jangan memulai Cargo lain sampai agen selesai.
- Scope 5 DNSCrypt `s5-dnscrypt` `977b5d10`: Go test-first RED/GREEN untuk wildcard IPv6 source berjalan di namespace loopback terisolasi. Rust belum dijalankan. Scope 7 agent meninjau commit tersebut; setelah itu agen DNSCrypt akan melepas slot sesuai urutan.
- Scope 7 `prep-runtime` `aaf394a7`: catatan statis memperlakukan sequence 185 sebagai kemungkinan race, bukan akar yang terbukti; payload mismatch author tidak tersimpan. Belum ada Rust replay/fuzz baru.
- Scope 4 config menunggu slot setelah Scope 8; oracle baseline Go dan reviewer sudah MERGE, tetapi tidak ada tes Rust RED/GREEN pada commit `47f95c4`.

## Latest stop checkpoint

- User requested all agents stop and a complete prompt handoff. All three agents have reported and stopped; no child process remains. The exact final state and continuation rules are in [PROMPT-NEXT-AI.md](PROMPT-NEXT-AI.md).
- Main branch is `rust-rewrite` at `c6ace9d0` before this checkpoint's documentation commit. `features.py` reports `1/447`; this is proof coverage, not LOC completion. No §9 completion claim is made.
- New local WIP tips: Scope12 `s-sys` `5b05a280`; Scope8 client RED setup `prep-dhcp` `c36863ac`; Scope7 test/map `prep-runtime` `068a3630`; DNSCrypt test/HANDOFF `s5-dnscrypt` `d5cc21bf`. Scope4 config remains clean at `s2-urlfilter` `78a58ce7`.
- Scope5's final 600-second UDP/TCP fuzz was stopped after about five minutes, exit 130, no counters; it is not PASS. Scope12 has a Go oracle PASS, but its current Rust tests after the final WIP edits are unrun. Scope8's current WIP intentionally reverses the fix and has not been tested. Scope7's new test is unrun, and sequence 185 is still unresolved. Scope4's Rust RED/GREEN is still pending.
- Root authored Scope12 HTTP foundation in the existing `s-sys` worktree and committed it WIP. See its crate HANDOFF for current files, CodeGraph mapping, evidence and gaps.
- No new worktree was created. Mirror push of the new WIP branches is still pending; prior user authorization to push to `mirror` remains in force.
