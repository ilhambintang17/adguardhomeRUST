#!/usr/bin/env python3
"""Generate rust/FEATURES.md from the Go sources.

A row is done when its id is listed in rust/features.done, one per line, as
`<id> <proof>`.  HTTP rows get their recorded cases from app-inputs/http.jsonl.
"""
import collections, glob, json, os, re, subprocess

ROOT = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
os.chdir(ROOT)
MOD = subprocess.check_output(["go", "env", "GOMODCACHE"], text=True).strip() + "/github.com/!adguard!team/"
read = lambda p: open(p, encoding="utf-8").read()
rows = []  # section, id, description, case
add = lambda s, i, d, c="": rows.append((s, i, d, c))

cases = collections.defaultdict(list)
for line in open("rust/app-inputs/http.jsonl"):
    c = json.loads(line)
    cases[(c["path"].split("?")[0])].append(c["name"])
src = {p: read(p) for p in glob.glob("internal/**/*.go", recursive=True)
       if not p.endswith("_test.go") and "/next/" not in p and "_windows" not in p and "/aghtest/" not in p}
consts = {}
for t in src.values():
    consts.update(re.findall(r'(\w+)\s*=\s*"(/control[^"]*)"', t))
seen = set()
for p, t in sorted(src.items()):
    for m in re.finditer(r'(?:Register\(\s*http\.Method(\w+),\s*|mux\.Handle\(\s*(?:http\.Method(\w+)\s*\+\s*" "\s*\+\s*)?|registerHTTP\(\s*http\.Method(\w+),\s*)"(/[^"]*)"', t):
        meth = (m[1] or m[2] or m[3] or "any").upper(); path = m[4]
        if (meth, path) not in seen:
            seen.add((meth, path))
            c = cases.get(path, [])
            add("Route HTTP", f"http:{meth}:{path}", p, f"app-cases: {len(c)}" if c else "")

for l, s, d in re.findall(r'description:\s*((?:.|\n)*?),\n\s*longName:\s*"([^"]+)",\n\s*shortName:\s*"([^"]*)"', read("internal/home/options.go")):
    add("Flag CLI", f"cli:--{s}", ("`-" + d + "` " if d else "") + " ".join(re.findall(r'["`]([^"`]*)["`]', l)))

for p in sorted(glob.glob("internal/configmgr/*.go")):
    t = read(p)
    for name, body in re.findall(r'^type (\w+) struct \{\n(.*?)^\}', t, re.S | re.M):
        for key in re.findall(r'yaml:"([^",]+)', body):
            add("Kunci config", f"config:{name}.{key}", os.path.basename(p))

for v in range(1, 36):
    add("Migrasi config", f"migrate:v{v}", f"skema {v - 1} ke {v}")



t = read(MOD + "urlfilter@v0.23.4/rules/network.go")
t = t[t.index("var optionHandlers"):]
for n in re.findall(r'^\t"([^"]+)":', t[:t.index("\n}")], re.M):
    add("Opsi aturan filter", f"rule:${n}", "rules/network.go")
for i, d in [("adblock-domain", "`||domain^`"), ("adblock-allow", "`@@||domain^`"), ("hosts", "`ip host1 host2`"),
             ("plain", "nama domain saja"), ("regexp", "`/.../`"), ("wildcard", "`*`, `|`, `^`"), ("comment", "`!` dan `#`")]:
    add("Opsi aturan filter", f"rule:{i}", d)

for i, d in [("udp", "UDP, truncation, balasan dari IP penerima"), ("tcp", "TCP, pipelining"), ("dot", "DNS-over-TLS, RFC 7858"),
             ("doh1", "DoH HTTP/1.1"), ("doh2", "DoH HTTP/2"), ("doh3", "DoH HTTP/3"), ("doq", "DNS-over-QUIC, RFC 9250"),
             ("dnscrypt", "DNSCrypt v2 UDP dan TCP"), ("clientid", "ClientID lewat SNI dan path DoH"), ("ddr", "DDR, `_dns.resolver.arpa`")]:
    add("Protokol DNS server", f"server:{i}", d)
for i in "plain tcp dot doh doh3 doq dnscrypt sdns domain-specific fallback bootstrap load-balance parallel fastest-addr private-ptr hosts".split():
    add("Protokol DNS upstream", f"upstream:{i}", "dnsproxy/upstream, dnsproxy/proxy")
for i, d in [("cache", "cache umum dan per subnet"), ("optimistic", "cache optimistic"), ("pending", "penggabungan query kembar"), ("ratelimit", "rate limit per subnet"),
             ("dns64", "DNS64"), ("ecs", "EDNS Client Subnet"), ("dnssec", "DNSSEC AD dan DO"), ("bogus-nxdomain", "bogus NXDOMAIN"), ("recursion", "deteksi rekursi PTR"),
             ("refuse-any", "REFUSE ANY"), ("access", "akses klien dan host"), ("proxy-protocol", "trusted proxies"), ("safebrowsing", "hash prefix safe browsing"),
             ("parental", "hash prefix parental"), ("safesearch", "safe search"), ("blocked-services", "layanan terblokir dan jadwal"), ("rewrites", "legacy rewrite"),
             ("dhcp-hosts", "jawaban dari lease DHCP"), ("ipset", "ipset Linux"), ("etc-hosts", "berkas hosts")]:
    add("Fitur DNS", f"dns:{i}", d)
for i, d in [("AdGuardHome.yaml", "config skema 35, dibaca dan ditulis"), ("stats.db", "bbolt + gob"), ("sessions.db", "bbolt"), ("querylog.json", "JSON per baris, rotasi `.1`"),
             ("filters", "`data/filters/<id>.txt`"), ("leases.json", "lease DHCP"), ("dnscrypt.yaml", "config resolver DNSCrypt"), ("pidfile", "berkas PID"), ("logfile", "log dan syslog")]:
    add("Format file", f"file:{i}", d)
for i, d in [("first-run", "alur instalasi awal"), ("login", "login, sesi, rate limit"), ("static", "frontend tertanam"), ("gzip", "kompresi balasan"), ("https", "HTTPS, redirect, HSTS"),
             ("h2c", "HTTP/2 tanpa TLS"), ("sighup", "SIGHUP memuat ulang"), ("sigterm", "berhenti bersih"), ("service", "kontrol service"), ("permcheck", "izin berkas"), ("pprof", "pprof"), ("e2e", "tes Playwright client_v2")]:
    add("Aplikasi", f"app:{i}", d)
for i, d in [("v4", "DHCPv4: discover sampai release"), ("v6", "DHCPv6 dan RA"), ("static", "lease statis"), ("options", "opsi DHCP kustom"), ("find", "cari server DHCP lain")]:
    add("DHCP", f"dhcp:{i}", d)

done = {}
if os.path.exists("rust/features.done"):
    done = dict(l.strip().split(" ", 1) for l in open("rust/features.done") if " " in l.strip())
ids = [r[1] for r in rows]
bad = set(done) - set(ids)
assert not bad, f"unknown ids in features.done: {bad}"
n = sum(i in done for i in ids)
out = [f"# Matriks fitur\n\nDibuat oleh `rust/tools/features.py`. Jangan diedit tangan: tandai baris di `rust/features.done`.\n\n**{n} dari {len(rows)} baris selesai.**\n"]
last = None
for s, i, d, c in rows:
    if s != last:
        k = [r for r in rows if r[0] == s]
        out.append(f"\n## {s} ({sum(r[1] in done for r in k)}/{len(k)})\n\n| Id | Keterangan | Kasus uji | Status |\n|---|---|---|---|")
        last = s
    c = "; ".join(x for x in [c, done.get(i, "")] if x) or "-"
    out.append(f"| `{i}` | {d.replace('|', chr(92) + '|')} | {c} | {'selesai' if i in done else 'belum'} |")
open("rust/FEATURES.md", "w").write("\n".join(out) + "\n")
print(f"{n}/{len(rows)}", {s: sum(r[0] == s for r in rows) for s in dict.fromkeys(r[0] for r in rows)})
