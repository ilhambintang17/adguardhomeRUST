# Scope 7, 8, 9, dan 10 · Runtime DNS, filtering, klien, log, dan statistik

Dokumen ini menjadi kontrak oracle `rust/oracle/runtime` dan spesifikasi uji untuk empat crate Wave 3 sebelum implementasi Rust dimulai:

| Scope | Crate | Sumber Go | Cakupan utama |
|---|---|---|---|
| 7 | `agh-filtering` | `internal/filtering/{filtering,blocked,dnsrewrite,rewrites,safesearch,hosts,reason,result}.go`, `rulelist/`, `rewrite/`, `hashprefix/`, `safesearch/` | Aturan blokir/allow, host file rules, blocked services + jadwal mingguan, safesearch, legacy rewrite, hashprefix (Safe Browsing/Parental via stub DNS), mode blokir |
| 8 | `agh-client` | `internal/client/`, `internal/whois/` | Klien persisten (`Persistent`, UID v7, validasi tag, benturan IP/MAC/CIDR/ClientID), `Find` & `FindLoose`, `ApplyClientFiltering`, runtime index (ARP/hosts/DHCP/rDNS/WHOIS), parser & redirect WHOIS |
| 9 | `agh-querylog`, `agh-stats` | `internal/querylog/`, `internal/stats/` | Ring buffer + flush JSONL + rotasi `.1`, binary search `older_than` + filter HTTP `GET /control/querylog`, anonimisasi IP `/16` & `/80`, unit statistik jam/hari bbolt+gob (`bin/ageddata`), rollup `GET /control/stats` |
| 10 | `agh-dnsforward` | `internal/dnsforward/` | 9 tahap `ServeDNS` (`initial`, `DDR`, `DHCP hosts`, `DHCP addrs`, `filter request`, `upstream`, `filter response`, `ipset`, `querylog + stats`), access list IP/CIDR/ClientID/blocked hosts, DNS64, HTTPS/SVCB hint filtering |

## Catatan perilaku Go penting

1. **Inisialisasi `filtering.InitModule`**: jadwal & aturan `blockedServices` dibangun sekali ke peta global sebelum `DNSFilter.New` atau `BlockedServices.Validate` dipanggil.
2. **Urutan pencarian klien (`internal/client`)**:
   - `Find`: `ClientID` -> IP langsung -> MAC via `dhcp.MACByIP` -> subnet (prefix terpanjang lebih spesifik) -> MAC eksplisit.
   - `ApplyClientFiltering`: `ClientID` -> IP langsung -> MAC via `dhcp.MACByIP`. Client yang hanya cocok lewat subnet tidak otomatis mendapat custom filtering di jalur ini (hanya lewat `Find` HTTP/querylog) kecuali di-match langsung; uji persis kontrak Go.
3. **Urutan `blocked.conf` dan `hosts` vs adblock (`DNSFilter.CheckHost`)**:
   - Rewrites legacy (`dnsFilter.processRewrites`) diperiksa lebih dulu jika `FilteringEnabled`, tetapi tetap tunduk pada aturan `blocked.conf` (`Rewritten` menang lebih awal sebelum checker lain).
   - `hostCheckers` berurutan: `hosts container` -> `filtering` (allow/block/host rules) -> `blocked services` -> `safe browsing` (TXT hashprefix) -> `parental` (TXT hashprefix) -> `safe search`.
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
| `filter_check` | `filtering` config inline, stub TXT hashprefix (`sb_hashes`/`parental_hashes`), `host`, `qtype`, `client_id`, `client_ip` | `{result: filtering.Result}` atau error inisialisasi |
| `client_script` | `initial_clients`, `dhcp_leases`, `arp_neighbors`, `steps` (`add`, `update`, `remove_by_name`, `find`, `find_loose`, `apply_filtering`, `list`, `whois_parse`) | `{steps: [...], persistent: [...], runtime: [...]}` |
| `querylog_script` | `config` (`rotation_hours`, `mem_size`, `enabled`, `file_enabled`, `anonymize`), optional base64 `file_json`/`file_json_1`, `steps` (`add`, `should_log`, `anonymize`, `search`, `clear`, `shutdown`) | `{steps: [...], file_json, file_json_1}` |
| `stats_script` | `config` (`limit_hours`, `enabled`, `ignored`, `unit_id`), optional base64 `db_file`, `steps` (`update`, `should_count`, `get_stats`, `top_clients_ip`, `reset`, `close`) | `{steps: [...], db_file}` |
| `dnsforward_script` | server config (`blocking_mode`, `refuse_any`, `aaaa_disabled`, `handle_ddr`, `dns64_prefixes`, `allowed_clients`, `disallowed_clients`, `blocked_hosts`, `local_domain`, rules, stub upstream records, `dhcp_leases`), `queries` | `{steps: [{rcode, blocked_client, blocked_rule, answers, cnames, raw_packet, result}], querylog_json, stats}` |

Semua tes di `rust/oracle/runtime/main_test.go` berjalan murni offline pada direktori sementara dan stub lokal.

## Bukti oracle scope 7–10

Folder per-scope `rust/oracle/{filtering,client,querylog,stats,dnsforward}` berisi `cases.jsonl`, tes Go yang menjalankan baris itu terhadap Go runtime oracle, serta `GO-TEST-MAP.md` yang menyebut setiap tes Go terkait dan status padanannya. Tes tambahan memakai stub loopback pada port sementara; tidak mengakses jaringan publik. Kasus JSONL yang sudah memiliki assertion tetap:

| Scope | Corpus tetap / tes lokal |
|---|---|
| 7 `agh-filtering` | host rule, hosts container, whitelist, parental, Safe Browsing, Google Safe Search, legacy rewrite, `$dnsrewrite`, blocked service; `rulelist.Engine.Refresh` mengganti rule lama dengan rule baru lewat server HTTP loopback. |
| 8 `agh-client` | mutasi persistent client dan konflik IP/CIDR, apply settings per-client, DHCP/ARP runtime, WHOIS parse dan redirect; `DefaultAddrProc` memakai rDNS exchanger dan WHOIS `net.Pipe`, serta storage ARP refresh mengganti neighbor lama. |
| 9 `agh-querylog` | pagination, client-ID search dan display name, domain/client ignore, disabled logging, filtering-reason search, backward result decode, file-disabled memory; scan file default dibuat dengan 50.101 record untuk membuktikan batas 50.000. |
| 9 `agh-stats` | domain/client ignore, month/day rollup, recent-hour rollup, upstream counts/latency, reset, 12.000 query count, dan close/reopen database. |
| 10 `agh-dnsforward` | UDP A, blocklist, CNAME target filtering, DHCP A/PTR, DNS64, DDR, `RefuseAny`/NOTIMP, disallowed client, nonlocal DHCP early finish, dan querylog; test lokal merekam `querylog.Add` serta `stats.Update` pada ServeDNS. |

Status pembuktian:

- Belum ada crate Rust scope 7–10 pada worktree oracle ini, sehingga semua bukti di atas membuktikan perilaku Go/oracle saja, bukan parity Rust.
- Peta tes memberi status PARTIAL, NOT_REPRESENTABLE, atau SCOPE 12 pada jalur yang belum punya input/output tetap. Rincian dan alasan per tes ada di tiap `GO-TEST-MAP.md`.
- Urutan tepat sembilan stage `ServeDNS` tetap terbuka. `internal/dnsforward/requesthandler.go::ServeDNS` mengiterasi handler secara internal tanpa observer stage; hasil akhir saja tidak membuktikan urutan. Jangan menganggap tabel stage di atas sebagai bukti test.
- HTTPS/SVCB upstream hint filtering tetap terbuka karena stub response runtime hanya menerima A/AAAA/CNAME/rcode. Admin HTTP config/settings endpoints adalah scope 12 dan tetap dipetakan terpisah.
