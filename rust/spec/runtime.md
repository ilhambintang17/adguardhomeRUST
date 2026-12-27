# Scope 7, 8, 9, dan 10 · Runtime DNS, filtering, klien, log, dan statistik

Dokumen ini menjadi kontrak oracle `rust/oracle/runtime` dan spesifikasi uji untuk empat crate Wave 3 sebelum implementasi Rust dimulai:

| Scope | Crate | Sumber Go | Cakupan utama |
|---|---|---|---|
| 7 | `agh-filtering` | `internal/filtering/{filtering,blocked,dnsrewrite,rewrites,safesearch,hosts,reason,result}.go`, `rulelist/`, `rewrite/`, `hashprefix/`, `safesearch/` | Aturan blokir/allow, host file rules, blocked services + jadwal mingguan, safesearch, legacy rewrite, hashprefix (Safe Browsing/Parental via stub DNS), mode blokir |
| 8 | `agh-client` | `internal/client/`, `internal/whois/` | Klien persisten (`Persistent`, UID v7, validasi tag, benturan IP/MAC/CIDR/ClientID), `Find` & `FindLoose`, `ApplyClientFiltering`, runtime index (ARP/hosts/DHCP/rDNS/WHOIS), parser & redirect WHOIS |
| 9 | `agh-querylog`, `agh-stats` | `internal/querylog/`, `internal/stats/` | Ring buffer + flush JSONL + rotasi `.1`, binary search `older_than` + filter HTTP `GET /control/querylog`, anonimisasi IPv4 `/16` & IPv6 `/48`, unit statistik jam/hari bbolt+gob (`bin/ageddata`), rollup `GET /control/stats` |
| 10 | `agh-dnsforward` | `internal/dnsforward/` | 9 tahap `ServeDNS` (`initial`, `DDR`, `DHCP hosts`, `DHCP addrs`, `filter request`, `upstream`, `filter response`, `ipset`, `querylog + stats`), access list IP/CIDR/ClientID/blocked hosts, DNS64, HTTPS/SVCB hint filtering |

## Catatan perilaku Go penting

1. **Inisialisasi `filtering.InitModule`**: jadwal & aturan `blockedServices` dibangun sekali ke peta global sebelum `DNSFilter.New` atau `BlockedServices.Validate` dipanggil.
2. **Urutan pencarian klien (`internal/client`)**:
   - `Find`: `ClientID` -> IP persis -> subnet yang memuat IP (prefix terpanjang dulu) -> MAC via `dhcp.MACByIP` -> parameter subnet (prefix persis) -> parameter MAC. MAC dari ARP tidak dipakai.
   - `ApplyClientFiltering`: `ClientID` -> IP persis -> subnet yang memuat IP (`index.findByIP`, `internal/client/index.go`) -> MAC via `dhcp.MACByIP`. Client yang hanya punya subnet ikut mendapat custom filtering dan parental.
   - `FindLoose`: `id` (ClientID, IP/subnet, atau MAC) -> MAC via `dhcp.MACByIP` -> IP tanpa zone.
3. **Urutan rewrite, hosts, dan aturan (`DNSFilter.CheckHost`)**:
   - Rewrite legacy (`processRewrites`) jalan lebih dulu bila `FilteringEnabled`. Bila hasilnya `Rewritten`, `CheckHost` langsung kembali: tidak ada checker lain (allow, block, blocked services, hashprefix, safe search) yang diperiksa, juga saat proteksi mati. Rewrite yang berakhir sebagai pengecualian meneruskan ke checker.
   - `hostCheckers` berurutan: `hosts container` (hanya bila `EtcHosts` ada) -> `filtering` (allow/block/host rules) -> `blocked services` -> `safe browsing` (TXT hashprefix) -> `parental` (TXT hashprefix) -> `safe search`.
   - Jadwal `blocked services` adalah jadwal jeda: selama `Schedule.Contains(now)` benar, layanan tidak diblokir.
4. **Query log (`querylog`)**:
   - `AnonymizeIP` memotong IPv4 menjadi `/16` (2 oktet akhir nol) dan IPv6 menjadi `/48` (10 byte akhir nol).
   - Saat `Start()`, goroutine `periodicRotate` langsung memanggil `checkAndRotate`: bila entri pertama `querylog.json` lebih tua dari `RotationIvl` dibanding `time.Now()`, `querylog.json` segera dipindah menjadi `querylog.json.1`.
   - Pencarian menggabungkan buffer memori (terbaru dulu) dan berkas `querylog.json` lalu `querylog.json.1`, mengekstrak `oldest` RFC3339Nano.
   - Parameter `limit`/`offset` mematikan batas pemindaian bawaan `maxFileScanEntries`.
5. **Statistik (`stats`)**:
   - Unit ID adalah jam mutlak Unix epoch; data >7 hari (`daysCount > 7`) diagregasi menjadi array harian (`time_units: "days"`), selebihnya per jam (`time_units: "hours"`).
   - `stats.db` menyimpan tiap unit dalam bucket `8`-byte big-endian `uint64` berisi `encoding/gob` `unitDB` pada key `[]byte{0}`.
6. **Pipeline 9 tahap (`dnsforward.ServeDNS`)**:
   - Tahap dijalankan berurutan; `resultCodeFinish` menghentikan sisa tahap (termasuk melewatkan querylog & stats, misalnya `AAAADisabled`, `use-application-dns.net.`, atau permintaan DHCP non-lokal).
   - `RefuseAny` (`dns.TypeANY`) ditangani oleh `proxy.Proxy` **sebelum** `ServeDNS` dan mengembalikan `NOTIMP` (`RcodeNotImplemented` = 4), bukan `REFUSED` (`5`), lalu dilewati dari query log.
   - `processFilteringAfterResponse` memeriksa jawaban upstream (CNAME, A, AAAA, HTTPS IP hints; membuang SVCBIPv6Hint bila `AAAADisabled`) dan menyimpan `origResp` ke query log bila diblokir.

## Kontrak Oracle JSONL (`go run ./rust/oracle/runtime`)

Setiap baris stdin adalah objek JSON dengan field `op`, dan menulis `{"ok": ...}` atau `{"err": "..."}`:

| `op` | Field masukan | Keluaran `ok` |
|---|---|---|
| `filter_check` | `filtering` config inline, `etc_hosts`, `service_schedule` (JSON mingguan API), stub TXT hashprefix (`sb_blocked`/`parental_blocked`), `host`, `qtype`, `client_id`, `client_ip` | `{result: filtering.Result, reason, matched}` atau error inisialisasi |
| `client_script` | `initial_clients`, `dhcp_leases`, `arp_neighbors`, `steps` (`add`, `update`, `remove_by_name`, `find`, `find_loose`, `apply_filtering`, `list`, `whois_parse`) | `{steps: [...], persistent: [...], runtime: [...]}` |
| `querylog_script` | `config` (`rotation_hours`, `mem_size`, `enabled`, `file_enabled`, `anonymize`), optional base64 `file_json`/`file_json_1`, `steps` (`add`, `should_log`, `anonymize`, `search`, `clear`, `shutdown`) | `{steps: [...], file_json, file_json_1}` |
| `stats_script` | `config` (`limit_hours`, `enabled`, `ignored`, `unit_id`), optional base64 `db_file`, `steps` (`update`, `should_count`, `get_stats`, `top_clients_ip`, `reset`, `close`) | `{steps: [...], db_file}` |
| `dnsforward_script` | config server (`refuse_any`, `aaaa_disabled`, `handle_ddr`, `dns64_prefixes`, `allowed_clients`, `disallowed_clients`, `blocked_hosts`, `local_domain`, `server_name`), `filtering`, `clients`, `stub_records` (`drop` = upstream diam), `dhcp_leases`, `queries` (`proto` udp/tcp/tls/https/dnscrypt, `client_id` hanya tls/https, `via_udp`) | `{steps: [{blocked_client, blocked_rule, dropped, error, rcode, answers, cnames, raw_packet, reason, result, trace}], querylog_json, stats}` |

Perilaku `dnsforward_script`:

- Query tanpa `via_udp` lewat `Server.Wrap(Server)`: access list, ekstraksi ClientID, lalu sembilan stage. Pemeriksaan milik `proxy.Proxy` (ratelimit, `RefuseAny`) hanya jalan dengan `via_udp`.
- Penolakan akses: UDP dan DNSCrypt di-drop (`dropped`, tanpa `rcode`), protokol lain `REFUSED`.
- `trace` berisi pesan logger context per query. Tiap stage mencatat `started processing ...` dan `finished processing ...` (stage ipset tanpa nama). Stage yang berhenti lebih awal tetap mencatat `finished`, lalu tidak ada stage berikutnya.
- `reason`/`result` diambil dari entri query log, jadi kosong untuk query yang tidak pernah dicatat.
- DoQ tidak didukung: `*quic.Conn` tidak bisa dipalsukan.

## Normalisasi keluaran

Nilai dari jam, random, atau urutan map diganti supaya dua run menghasilkan byte yang sama. Port Rust harus menerapkan aturan yang sama sebelum membandingkan.

- UID klien tanpa `uid`: `00000000-0000-7000-8000-%012d` menurut urutan pembuatan.
- Waktu yang diambil selama script (hasil search, `oldest`, `querylog.json`, `querylog.json.1`): `2000-01-01T00:00:00Z` + peringkat kronologis dalam detik. Waktu dari input tidak diubah. `oracle main` memakai `time.Local = UTC`.
- ID pesan DNS selalu 42.
- Top list statistik: urut nilai turun, lalu nama. `top_clients_ip`: urut teks, dibandingkan sebagai himpunan. Seri tepat di batas potong tetap acak, jadi kasus uji tidak boleh punya seri di sana.
- `dnsforward_script`: `Elapsed` 0, `avg_processing_time` dan waktu upstream 0, alamat stub menjadi `stub-upstream`, port loopback di teks error menjadi `PORT`.
- `db_file` berbeda antar-run (bbolt dan urutan gob). Bandingkan lewat buka ulang, bukan byte.

`unit_id` di `stats_script` menggeser jam unit lalu menunggu flush periodik Go yang asli menyimpan unit lama, sehingga rotasi deterministik.

Semua tes di `rust/oracle/runtime/main_test.go` berjalan murni offline pada direktori sementara dan stub lokal.

## Bukti oracle scope 7–10

Folder per-scope `rust/oracle/{filtering,client,querylog,stats,dnsforward}` berisi `cases.jsonl`, `golden.jsonl` (seluruh keluaran yang sudah dinormalisasi; `ORACLE_REGEN=1` menulis ulang), tes Go yang menjalankan baris itu terhadap Go runtime oracle, serta `GO-TEST-MAP.md` yang menyebut setiap tes Go terkait dan status padanannya. Tes tambahan memakai stub loopback pada port sementara; tidak mengakses jaringan publik. Kasus JSONL yang sudah memiliki assertion tetap:

| Scope | Corpus tetap / tes lokal |
|---|---|
| 7 `agh-filtering` | network rule, host rule (null IP dan dua IP), hosts container dari `EtcHosts`, whitelist, parental, Safe Browsing, Google Safe Search, legacy rewrite, rewrite mengalahkan block, `$dnsrewrite`, blocked service dengan dan tanpa jadwal jeda; hasil penuh di `golden.jsonl`; `rulelist.Engine.Refresh` lewat server HTTP loopback. |
| 8 `agh-client` | add/update/find/remove termasuk ID lama hilang, konflik IP/CIDR, subnet-only dengan prefix terpanjang, settings per-client, MAC DHCP dipakai dan MAC ARP tidak, WHOIS parse dan redirect dengan alamat yang di-dial; `DefaultAddrProc` dan refresh ARP. |
| 9 `agh-querylog` | pagination, client-ID search dan display name, domain/client ignore, disabled logging, filtering-reason search, backward result decode, file-disabled memory; scan file default dibuat dengan 50.101 record untuk membuktikan batas 50.000. |
| 9 `agh-stats` | domain/client ignore, month/day rollup, recent-hour rollup, upstream counts/latency, reset, 12.000 query count, dan close/reopen database. |
| 10 `agh-dnsforward` | UDP A, blocklist, CNAME target and blocked upstream A/AAAA IPs, DHCP A/PTR, DNS64, DDR, `RefuseAny` → NOTIMP, drop/REFUSED per protokol, ClientID DoT/DoH/DoQ from live listener SNI (including strict-SNI mismatch and DoH SNI-over-Host precedence), `$client` and `$ctag` rules, `user_rules`, `/etc/hosts`, `$dnsrewrite` A, custom/null/NXDOMAIN/REFUSED block modes, client CIDR, `blocked_hosts`, canary and healthcheck early finishes, error upstream, trace stage persis, query log dan statistik. |

Status pembuktian:

- Bukti Go/oracle di atas tidak membuktikan parity Rust. Scope 10 sudah memiliki crate `agh-dnsforward` dalam bentuk kerangka test-first, tetapi implementasi handler dan tes Rust belum diverifikasi; scope 7–9 juga masih menunggu integrasi/parity sesuai handoff masing-masing.
- Peta tes memberi status PARTIAL, NOT_REPRESENTABLE, atau SCOPE 12 pada jalur yang belum punya input/output tetap. Rincian dan alasan per tes ada di tiap `GO-TEST-MAP.md`.
- Urutan sembilan stage `ServeDNS` dibuktikan oleh `trace` pada jalur penuh, request terfilter, tiap early finish, dan error upstream (`rust/oracle/dnsforward/cases_test.go`).
- HTTPS/SVCB upstream hint filtering tetap terbuka karena stub response runtime hanya menerima A/AAAA/CNAME/rcode. Admin HTTP config/settings endpoints adalah scope 12 dan tetap dipetakan terpisah.
