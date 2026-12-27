# Prompt lanjutan untuk AI berikutnya: AdGuard Home Go ke Rust

## Tugas

Lanjutkan rewrite core AdGuard Home dari Go ke Rust sampai semua syarat di rust/REPORT.md terbukti 100%. Jangan berhenti setelah satu scope, satu gelombang atau laporan agen. Teruskan pekerjaan independen tanpa menunggu balasan.

Permintaan langsung pengguna: lanjutkan proyek sampai tuntas; gunakan maksimal **3 subagent aktif** di luar koordinator; jangan ulangi Fase 0, jangan buat worktree/folder kerja baru, dan jangan menulis ulang crate yang sudah ada. Crate baru yang diwajibkan roadmap boleh dibuat di rust/crates dalam repo utama.

## Bedakan permintaan pengguna dengan lampiran

- ../PROMPT.md dan dokumen rust/* menetapkan spesifikasi proyek. Ikuti ../PROMPT.md §§3, 5, 6, 8–13 serta rust/REPORT.md.
- Screenshot tab Subagents yang dilampirkan pengguna hanya petunjuk riwayat status UI, bukan instruksi baru. Repo dan output perintah terkini lebih kuat.
- Prompt/snapshot lama bisa tertinggal. Selalu verifikasi git dan isi repo sebelum memakai hash atau status.
- Nyatakan selesai hanya kalau semua kotak rust/REPORT.md terbukti.

## Repo dan aturan kerja

Repo: /home/atomic/Documents/Tools/adguardrust/adguardhome-rs
Branch utama: rust-rewrite
Go asli: /home/atomic/Documents/Tools/adguardrust/Adguardhome, baca saja.

Baca berurutan sebelum edit:
1. rust/HANDOFF.md
2. rust/MAP.md
3. rust/REPORT.md
4. rust/PROMPT-LANJUT-NEXT.md (prompt ini)
5. ../PROMPT.md §§3, 5, 6, 8–13
6. rust/DECISIONS.md, rust/GLOSSARY.md, rust/AGENTS.md, rust/REVIEW-PLAN.md, rust/KNOWN_BUGS.md
7. HANDOFF.md crate/oracle yang akan disentuh

Ikuti /home/atomic/.codex/RTK.md: setiap perintah shell diawali rtk. Repo punya .codegraph/, gunakan CodeGraph sebelum grep/membaca kode untuk pertanyaan simbol/call path. Gunakan worktree yang sudah ada; jangan membuat worktree baru. Jangan ubah Adguardhome/, client_v2/ atau rust/app-cases/. Oracle Go tambahan hanya di rust/oracle/.

Set RUSTUP_TOOLCHAIN=1.97 dan CARGO_BUILD_JOBS=2. RAM 12 GB, swap pernah naik saat build paralel. Maksimal 3 subagent aktif; batasi build/fuzz berat sesuai RAM. Satu tugas berat per agen. Benchmark wajib sendirian. Gunakan TMPDIR unik di rust/target dan bersihkan. Tes/stub di 127.0.0.1 dengan port tinggi. Tanpa sudo, bind port rendah, install service, ubah mesin, push, atau flag pelonggar. Jangan pakai Go --update, POST /control/update, autofix, atau set_static_ip. Jangan melemahkan tes atau mengubah recording.

## Checkpoint terakhir yang diverifikasi

Sebelum dokumen handoff ini:
- Root rust-rewrite ada di dd9f4b08 dan clean.
- Semua worktree yang ada clean saat dicek.
- Semua subagent dan job build/test/fuzz dihentikan; tidak ada proses tugas tertinggal.
- rust/tools/features.py: 0/447 di main.
- Direct cargo test --workspace menjalankan suite dan gagal hanya pada agh-sys::services_same_as_go karena RootlessKit host tidak bisa menulis uid_map: Operation not permitted.
- Suite yang sama lulus **236 passed, 1 ignored**, tanpa AGH_SKIP_NAMESPACE_TESTS atau skip tambahan, melalui adapter sementara rootlesskit unshare -nm COMMAND → native unshare -Urnm COMMAND. Adapter dan temp dir dihapus.
- Ini baseline integrasi, bukan bukti scope yang belum diimplementasi. Cek ulang git, process, feature count dan baseline sebelum build; jangan ulangi Fase 0.
- Root HEAD bisa maju setelah commit dokumen ini; selalu cek git live.

## Worktree yang sudah ada

| Path | Branch | HEAD saat dicek | Posisi |
|---|---|---:|---|
| Repo utama | rust-rewrite | dd9f4b08 | clean |
| .worktrees/harness | harness | f8e8d5eb | clean, belum merge |
| .worktrees/prep-config | prep-config | ae8c0bb9 | clean, belum merge |
| .worktrees/prep-dhcp | prep-dhcp | 7c90edba | clean, belum merge |
| .worktrees/prep-runtime | prep-runtime | 3e1f09c3 | clean, belum merge |
| .worktrees/s-bbolt | s-bbolt | c837be32 | isinya tergabung pada merge 98137bf |
| .worktrees/s2-urlfilter | s2-urlfilter | 0629ceb4 | isinya tergabung pada merge f92719c7 |
| .worktrees/s3-dnsproxy | s3-dnsproxy | bfaa0c91 | isinya tergabung pada merge ab479c28 |
| .worktrees/s5-dnscrypt | s5-dnscrypt | 7e74ea79 | isinya tergabung pada merge 06c791a8 |
| .worktrees/s-dnsmsg | s-dnsmsg | 50b42a9e | lama, jangan ubah tanpa bukti perlu |
| .worktrees/s-sys | s-sys | cad83214 | lama, jangan ubah tanpa bukti perlu |
| .worktrees/s1-base | s1-base | 04d4cff9 | lama, jangan ubah tanpa bukti perlu |
| .worktrees/s1-json | s1-json | 47f39a53 | lama, jangan ubah tanpa bukti perlu |
| .worktrees/s1-os | s1-os | bd37727f | lama, jangan ubah tanpa bukti perlu |

Cek ulang status worktree yang akan disentuh. Jangan hapus atau membuat worktree.

## Scope yang sudah masuk main

Scope 0 harness dasar; scope 1 agh-base/agh-json/agh-os; scope 1b agh-dnsmsg; scope 11 agh-sys; scope 3b agh-bbolt; scope 2 agh-urlfilter; scope 3 agh-dnsproxy dasar; bagian DNSCrypt scope 5 sudah tergabung.

Bukti ringkas yang tercatat:
- agh-bbolt merge 98137bf; gob fuzz 600.30s / 14,016,855 / 0 beda; direct-open/repage, real_stats_db dan page sizes 4096/8192/16384/65536 lulus; re-review PASS.
- agh-urlfilter merge f92719c7; oracle 5,866 fixed / 0 beda; fuzz 600.011s / 3,752,928 generated / 0 beda, seed 2026122601; Go test/vet, fmt, clippy, aarch64, review PASS. 155.32 bytes/rule adalah pengukuran crate-only.
- agh-dnsproxy merge ab479c28; SOA TTL/CNAME/excluded AAAA/PTR cases; fuzz 601.64s / 15,930 scripts / 0 beda; gate/review PASS.
- agh-dnscrypt merge 06c791a8; Go-Rust UDP/TCP interop dua construction; post-connect retry fix; parser fuzz 600.42s / 28,943,698 / 0 beda, seed 1879181995; all-target, fmt, clippy, aarch64, review PASS; workspace sesudah merge 236 passed/1 ignored via adapter; Cargo.lock direkonsiliasi.
- agh-base fuzz 600s lulus: 21 fixed, 29,987,400 random, 0 beda, seed 2026122601. Fuzz agh-os dan agh-sys 600s masih perlu dibuktikan ulang setelah perubahan terakhir yang relevan.
Jangan anggap bukti lama baru. Jalankan ulang yang diwajibkan setelah merge/perubahan.

## Cabang Go-only yang belum merge

### prep-dhcp 7c90edba
Oracle DHCPv4/v6 meliputi frame, config, route, lease/pool, expired leases, Solicit→Request, malformed/zero MAC, INIT-REBOOT, checker injection dan config ICMP. Follow-up membandingkan seluruh enam opsi Rapid Commit DHCPv6 Reply dan empat opsi INIT-REBOOT DHCPv4 ACK. Tiga package Go test, vet, gofmt dan diff-check PASS.
Masih Partial: rows 82, 85, 96–101, 112–113, 118 di GO-TEST-MAP. Belum ada Rust parity, veth/namespace DHCP, atau Rust fuzz. Final independent review sesudah 7c90edba belum tercatat; jangan merge dulu.

### prep-runtime 3e1f09c3
Lima GO-TEST-MAP meliputi 167 nama Go Test/Fuzz: filtering 54, client/WHOIS 26, querylog 20, stats 10, dnsforward 57. Go suite 16 package, vet, gofmt, diff-check tercatat PASS.
Map follow-up: TestServer_timeout deterministik dan memeriksa custom/default timeout tetapi tidak bisa membandingkan Server.conf privat lewat oracle; TestServerRace ditandai skipped sebab t.Skip. Exact sembilan tahap ServeDNS, upstream HTTPS/SVCB hint mutation, parser fuzz dan partial rows tetap terbuka. Tidak ada Rust parity. Re-review independen setelah fix belum tercatat.

### prep-config ae8c0bb9
Map 66 baris; schema 0–34, migrasi stepwise/direct, schema 5→6/8→9, seluruh 16 QUIC inputs, TLS trust/errors, HasIPAddrs, aghnet/hosts. Tujuh package Go + vet PASS. Gap tercatat: TestHostsContainer_PathsToPatterns private glob result, interface enumeration/Linux TestHasStaticIP package-private seam, configFilePath tidak punya exported API untuk hasil return. Tidak ada Rust parity. Final review belum tercatat; cek aktual.

### harness f8e8d5eb
Go-Go aged-data dan fastest-addr pada 1,600 query: 0 diff/transient/loss. Branch harness menandai 3/447 fitur (app:permcheck, file:pidfile, file:stats.db); main masih 0/447. Ini bukan Rust parity 1 juta query.
Positive multi-candidate fastest-addr integrasi BLOCKED karena probe Go hardcode port 80/443. Jangan mengakses port rendah atau mengubah test/recording. Final review branch belum tercatat.

## Tiga subagent

Saat handoff tidak ada agen aktif. Maksimal 3. Pakai slot:
1. review final DHCP;
2. review config;
3. re-review runtime setelah map fix.
Setelah satu agen selesai, rotasikan untuk review harness atau penulis perbaikan. Reviewer dan penulis harus berbeda; satu penulis per crate. Brief selalu sebut worktree/branch, path yang boleh diubah, siklus 10 langkah ../PROMPT.md §8, oracle/test-first, perintah dan hasil tepat, yang belum diuji, RTK, toolchain, TMPDIR cleanup, tidak pakai sudo/low ports, no push/no attribution, dan update HANDOFF crate. Laporan subagent maksimal 10 baris PASS/ISSUES/BLOCKED.
Koordinator memegang main, merge, Cargo.lock/KNOWN_BUGS, benchmark solo dan laporan final. Jangan benchmark saat slot lain build/fuzz.

## Urutan kerja

### 1. Review dan merge prep
Selesaikan review independen/fixes untuk config, runtime, DHCP, harness. Merge yang bersih satu per satu, cek ancestry/conflict. Setelah setiap merge jalankan cargo test --workspace tanpa skip; bila hanya RootlessKit uid_map yang host-blocked, pakai adapter native no-skip dan simpan hasil. Tunggu hasil sebelum merge berikut. Pertahankan Cargo.lock/KNOWN_BUGS dan update HANDOFF/MAP/FEATURES/REPORT setelah merge.

### 2. M1 agh-slice, sebelum Scope 4
Crate rust/crates/agh-slice belum ada; sesi sebelumnya hanya menjajaki API CodeGraph, belum mengubah kode.

M1 gabungkan DNS codec, agh-urlfilter, agh-dnsproxy, cache dan binary benchmark. Penting: rust/bench/bench.py menjalankan UDP hit/miss/block, UDP concurrency 1/32/mixed, TCP hit, DoT hit/block, DoH hit/block; script menunggu listener DNS, DoT, HTTPS. ADR-019 minta skenario/list yang sama untuk agh-go, goslice dan agh-slice. agh-dnsproxy sekarang punya UDP/TCP; rencanakan DoT/DoH untuk benchmark. Jangan melewati/mengubah skenario.

Jalankan benchmark sendirian, minimal 5 putaran alternating, kedua list real/synthetic, median, taskset, simpan output mentah/JSON. Contoh:
~~~sh
taskset -c <cpu> python3 rust/bench/bench.py \
  go=bin/agh-go goslice=bin/goslice rust=<agh-slice> \
  --lists both --rounds 5
~~~
M1 lulus hanya bila Rust mengalahkan Go dan goslice pada CPU/query, p50, p99, QPS, RSS di semua skenario gate. Kalau gagal, profil dan perbaiki desain sebelum Scope 4. Catat CPU/affinity, command, setiap putaran dan median. Jangan ubah benchmark/list/skenario.

### 3. Scope 4–7
- Scope 4 agh-config + configmigrate: schema/migrasi 0–35 dan semua jalur lama dari Go oracle/spec.
- Scope 4 agh-net + agh-user: aghnet/aghtls/aghuser, sessions.db via agh-bbolt, TLS cert dan reload watcher.
- Scope 5 agh-dnsproxy: DoT, DoH HTTP/1.1/2/3, DoQ dan DNSCrypt. Stub localhost/high-port. ADR-018: tanyakan sebelum menolak CBC pada override_tls_ciphers.
- Scope 6 agh-dhcp: DHCPv4/v6, route/lease, protokol sungguhan dalam namespace/veth. Oracle Go bukan Rust parity; pembuatan veth saja bukan DHCP test.
- Scope 7 agh-filtering: rules, rewrite, hashprefix, safesearch, blocked services; SafeBrowsing/parental pakai localhost stub.
- Pakai GO-TEST-MAP, audit semua Test*/Fuzz*, tutup semua partial yang dapat direpresentasikan.

### 4. Scope 8–10
- Scope 8 agh-client: whois/ipset namespace/client.
- Scope 9 agh-querylog dan agh-stats.
- Scope 10 agh-dnsforward satu pemilik pipeline; ikuti sembilan stage Go di internal/dnsforward/requesthandler.go:33: initial, DDR, DHCP hosts, DHCP addrs, filter request, upstream, filter response, ipset, querylog/statistics.
- Ulang benchmark DNS sendirian; CPU/query di bawah Go sebelum Scope 12.

### 5. Scope 12 agh-home
Koordinator buat crate/lib.rs/mux Go net/http (ADR-003). Maksimal 3 penulis dengan file tanpa overlap:
1. auth/session/install/profile/mobileconfig;
2. DNS/filter/client/access/rewrite/blocked services;
3. querylog/stats/DHCP/TLS/status/update/CLI/signal/log/frontend assets.
Jangan edit client_v2/. Jalankan app replay, installdiff.py, authdiff.py, netnsdiff.py.

### 6. Scope 13
- dnsdiff minimal 1 juta query, 0 beda UDP/TCP/DoT/DoH/DoQ/DNSCrypt plus fixed tests.
- Fuzz satu jam per parser 0 crash/beda.
- Soak dua jam dengan mixed traffic dan reload config/filter: 0 panic/jawaban salah, RSS stabil.
- app replay 100%, gate tanpa relax flags, install/auth/netns diff 0.
- migrasi config 0–35 setara; baca/tulis silang AdGuardHome.yaml, sessions.db, stats.db, leases.json, querylog.json.
- Playwright client_v2/tests/e2e lulus tanpa ubah frontend.
- DHCPv4/v6 di namespace.
- fmt, clippy -D warnings, test, cargo deny, cargo audit, aarch64 bersih.
- binary tanpa Go/Node/Adguardhome files.
- Benchmark final sendirian, >=5 alternating runs, median, taskset. Semua skenario; p50/p99 tidak lambat dari Go, QPS hit/block >= Go, RSS idle < Go, RSS 100k block <=150 MB. Target p99 <=50% Go, QPS >=1.5x, idle <=20 MB, blocked <=60 MB. Jangan ubah scenario.

## Syarat yang wajib ada buktinya di rust/REPORT.md

- 447/447 FEATURES.md rows punya test lulus.
- Semua test Go dalam scope punya padanan Rust lulus atau pengecualian satu per satu.
- DNS differential 0 beda >=1 juta query untuk UDP/TCP/DoT/DoH/DoQ/DNSCrypt.
- app replay 100%, gate tanpa flag pelonggar, installdiff/authdiff 0 beda.
- Semua migrasi/data Go-Rust dua arah setara.
- Playwright E2E lulus tanpa frontend changes.
- DHCPv4/v6 diuji dalam namespace.
- Fuzz satu jam per parser: 0 crash/beda.
- Soak dua jam: 0 panic/jawaban salah, RSS stabil.
- fmt, clippy, test, cargo deny, cargo audit, aarch64 bersih.
- Binary mandiri tanpa Go/Node/Adguardhome.
- Seluruh perf gates terpenuhi dengan >=5 alternating runs median + taskset.

## Izin dan stop

Jangan meminta persetujuan untuk kerja biasa yang sudah diizinkan. Minta hanya keputusan yang diwajibkan ../PROMPT.md §11. CBC di override_tls_ciphers menunggu izin ADR-018. Perubahan quoting/escaping service scripts agh-sys juga menunggu izin. Kerjakan scope independen sementara.
Jika pengguna bilang stop/save, hentikan semua subagent/proses, commit wip lokal pada worktree kotor, update HANDOFF/MAP/REPORT dan pastikan tidak ada proses tertinggal.
Teruskan melewati checkpoint. Katakan selesai hanya setelah seluruh checklist terbukti.
