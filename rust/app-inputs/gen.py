#!/usr/bin/env python3
"""Generate rust/app-inputs/http.jsonl: requests for every HTTP route.

Used by `rust-anything app record --http` and by the live HTTP diff harness.
Requests run in file order, so state built by one case is visible to the next.
"""
import base64, json, os

HERE = os.path.dirname(os.path.abspath(__file__))
L = HERE + "/lists/"
AUTH = "Basic " + base64.b64encode(b"admin:test-password-1").decode()
CERT = open(HERE + "/cert.pem").read()
KEY = open(HERE + "/key.pem").read()
B64 = lambda s: base64.b64encode(s.encode()).decode()
out = []


def add(tag, method, path, body=None, auth=True, headers=None, ctype="application/json"):
    h = {}
    if auth:
        h["Authorization"] = AUTH
    if body is not None and ctype:
        h["Content-Type"] = ctype
    h.update(headers or {})
    c = {"name": f"{len(out) + 1:04d}-{tag}", "method": method, "path": path}
    if h:
        c["headers"] = h
    if body is not None:
        c["body"] = body if isinstance(body, str) else json.dumps(body)
    out.append(c)


C = "/control"
GETS = """status dns_info querylog querylog/config stats stats/config tls/status filtering/status
safebrowsing/status parental/status safesearch/status clients access/list blocked_services/all
blocked_services/get rewrite/list rewrite/settings profile dhcp/status""".split()
POSTS = """dns_config protection test_upstream_dns tls/configure tls/validate dhcp/set_config
dhcp/find_active_dhcp dhcp/add_static_lease dhcp/remove_static_lease dhcp/update_static_lease
filtering/config filtering/add_url filtering/remove_url filtering/set_url filtering/refresh
filtering/set_rules clients/add clients/delete clients/update clients/search access/set
rewrite/add rewrite/delete""".split()
PUTS = """querylog/config/update stats/config/update safesearch/settings
blocked_services/update rewrite/settings/update rewrite/update profile/update""".split()
EMPTY = """cache_clear querylog_clear stats_reset safebrowsing/enable safebrowsing/disable
parental/enable parental/disable dhcp/reset dhcp/reset_leases""".split()
slug = lambda p: p.strip("/").replace("/", "-").replace("_", "-")

# Initial state, no credentials, bad credentials, wrong method.
for p in GETS:
    add("get-" + slug(p), "GET", f"{C}/{p}")
    add("noauth-" + slug(p), "GET", f"{C}/{p}", auth=False)
    add("method-" + slug(p), "POST", f"{C}/{p}", {})
for p in POSTS + PUTS:
    m = "PUT" if p in PUTS else "POST"
    add("noauth-" + slug(p), m, f"{C}/{p}", {}, auth=False)
    add("method-" + slug(p), "GET", f"{C}/{p}")
    add("badjson-" + slug(p), m, f"{C}/{p}", "{")
    add("emptybody-" + slug(p), m, f"{C}/{p}")
    add("array-" + slug(p), m, f"{C}/{p}", "[1]")
    add("string-" + slug(p), m, f"{C}/{p}", '"x"')
    add("null-" + slug(p), m, f"{C}/{p}", "null")
    add("ctype-" + slug(p), m, f"{C}/{p}", "{}", ctype="text/plain")
    add("noctype-" + slug(p), m, f"{C}/{p}", "{}", ctype=None)
    add("charset-" + slug(p), m, f"{C}/{p}", "{}", ctype="application/json; charset=utf-8")
for p in EMPTY:
    add("method-" + slug(p), "GET", f"{C}/{p}")
    add("noauth-" + slug(p), "POST", f"{C}/{p}", auth=False)
    add("do-" + slug(p), "POST", f"{C}/{p}")
    add("emptyct-" + slug(p), "POST", f"{C}/{p}", headers={"Content-Type": "application/json"})
for p in ["safebrowsing", "parental"]:
    for b in [{"enabled": True}, {"enabled": False}, {"enabled": "x"}, "{", {}]:
        add("put-" + p, "PUT", f"{C}/{p}", b)
        add("st-" + p, "GET", f"{C}/{p}/status")

# Authentication.
bad = "Basic " + base64.b64encode(b"admin:wrong").decode()
add("auth-bad-basic", "GET", f"{C}/status", auth=False, headers={"Authorization": bad})
add("auth-garbage", "GET", f"{C}/status", auth=False, headers={"Authorization": "Basic !!!"})
add("auth-bearer", "GET", f"{C}/status", auth=False, headers={"Authorization": "Bearer x"})
add("auth-cookie-bad", "GET", f"{C}/status", auth=False, headers={"Cookie": "agh_session=zz"})
add("auth-cookie-unknown", "GET", f"{C}/status", auth=False,
    headers={"Cookie": "agh_session=" + "ab" * 16})
add("login-bad", "POST", f"{C}/login", {"name": "admin", "password": "no"}, auth=False)
add("login-nouser", "POST", f"{C}/login", {"name": "no", "password": "no"}, auth=False)
add("login-badjson", "POST", f"{C}/login", "{", auth=False)
add("login-types", "POST", f"{C}/login", {"name": 1}, auth=False)
add("login-get", "GET", f"{C}/login", auth=False)
add("logout-nocookie", "GET", f"{C}/logout")
add("logout-badcookie", "GET", f"{C}/logout", headers={"Cookie": "agh_session=zz"})
for p in ["/", "/login.html", "/index.html", "/install.html", "/forgot_password.html", "/nope",
          "/assets/", "/assets/nope.png", "/control/", "/control/nope", "/dns-query", "/..%2f",
          "/favicon.ico", "/robots.txt", "/control//status", "/control/status/"]:
    add("page-noauth" + slug(p), "GET", p, auth=False)
    add("page" + slug(p), "GET", p)
add("page-head", "HEAD", "/login.html", auth=False)
add("page-ims", "GET", "/login.html", auth=False,
    headers={"If-Modified-Since": "Wed, 01 Jan 2020 00:00:00 GMT"})
add("page-range", "GET", "/login.html", auth=False, headers={"Range": "bytes=0-9"})

# Rewrites.
R = f"{C}/rewrite"
for d, a in [("a.example", "192.0.2.9"), ("a.example", "192.0.2.9"), ("*.w.example", "2001:db8::1"),
             ("c.example", "a.example"), ("a.example", "A"), ("a.example", "AAAA"), ("", "1.1.1.1"),
             ("x.example", ""), ("UPPER.Example", "192.0.2.10"), ("bücher.example", "192.0.2.11"),
             ("x.example", "not an ip"), ("dot.example.", "192.0.2.12")]:
    add("rw-add", "POST", f"{R}/add", {"domain": d, "answer": a})
add("rw-add-disabled", "POST", f"{R}/add", {"domain": "off.example", "answer": "192.0.2.1", "enabled": False})
add("rw-list", "GET", f"{R}/list")
E1 = {"domain": "a.example", "answer": "192.0.2.9", "enabled": True}
add("rw-upd", "PUT", f"{R}/update", {"target": E1, "update": {**E1, "answer": "192.0.2.99"}})
add("rw-upd-missing", "PUT", f"{R}/update", {"target": {**E1, "domain": "zz"}, "update": E1})
add("rw-del", "POST", f"{R}/delete", {"domain": "c.example", "answer": "a.example"})
add("rw-del-missing", "POST", f"{R}/delete", {"domain": "none.example", "answer": "1"})
add("rw-list", "GET", f"{R}/list")
for v in [False, "x", True]:
    add("rw-set", "PUT", f"{R}/settings/update", {"enabled": v})
    add("rw-settings", "GET", f"{R}/settings")

# Filters and rules.
F = f"{C}/filtering"
for u, w in [(L + "one.txt", False), (L + "one.txt", False), (L + "two.txt", False),
             (L + "allow.txt", True), (L + "html.txt", False), (L + "none.txt", False),
             ("/etc/passwd", False), ("ftp://x.example/a", False), ("http://", False), ("", False),
             ("http://127.0.0.1:1/list.txt", False), ("::bad", False), ("relative/path", False)]:
    add("flt-add", "POST", f"{F}/add_url", {"name": "n", "url": u, "whitelist": w})
add("flt-status", "GET", f"{F}/status")
for u, d, w in [(L + "one.txt", {"name": "new", "url": L + "one.txt", "enabled": True}, False),
                (L + "two.txt", {"name": "two", "url": L + "two.txt", "enabled": False}, False),
                (L + "zzz.txt", {"name": "two", "url": L + "two.txt", "enabled": False}, False),
                (L + "one.txt", {"name": "two", "url": L + "two.txt", "enabled": True}, False),
                (L + "one.txt", {"name": "two", "url": "bad", "enabled": True}, False),
                (L + "one.txt", None, False)]:
    add("flt-set", "POST", f"{F}/set_url", {"url": u, "data": d, "whitelist": w})
add("flt-status", "GET", f"{F}/status")
add("flt-refresh", "POST", f"{F}/refresh", {"whitelist": False})
add("flt-refresh-w", "POST", f"{F}/refresh", {"whitelist": True})
for b in [{"enabled": True, "interval": 24}, {"enabled": True, "interval": 5},
          {"enabled": False, "interval": 0}, {"enabled": True, "interval": -1},
          {"enabled": True, "interval": "1"}, {"enabled": True, "interval": 72}]:
    add("flt-config", "POST", f"{F}/config", b)
RULES = ["||blocked.example^", "@@||fine.blocked.example^", "192.0.2.77 hosts.example h2.example",
         "||rewrite.example^$dnsrewrite=192.0.2.5", "||cn.example^$dnsrewrite=NOERROR;CNAME;a.example",
         "||mx.example^$dnsrewrite=NOERROR;MX;10 mail.example", "||nx.example^$dnsrewrite=NXDOMAIN;;",
         "||t.example^$dnstype=AAAA", "||cl.example^$client=192.0.2.200", "! comment", "", "# hash",
         "/^re[0-9]+\\.example$/", "||bad^$unknown", "||imp.example^$important",
         "@@||imp.example^", "||ref.example^$dnsrewrite=REFUSED", "|exact.example|", "part.exa",
         "||svcb.example^$dnsrewrite=NOERROR;HTTPS;1 . alpn=h3", "||deny.example^$denyallow=x.deny.example",
         "*.wild.example", "||bf.example^$badfilter", "||bf.example^", "::1 six.example"]
add("rules-set", "POST", f"{F}/set_rules", {"rules": RULES})
add("flt-status", "GET", f"{F}/status")
HOSTS = """blocked.example sub.blocked.example fine.blocked.example hosts.example h2.example rewrite.example
cn.example mx.example nx.example t.example cl.example re12.example re.example imp.example ref.example
exact.example sub.exact.example part.example svcb.example deny.example x.deny.example a.wild.example
wild.example bf.example six.example one.example ok.one.example mod.example rw.example two.example
allowed.example a.example q.w.example upper.example off.example clean.example BLOCKED.EXAMPLE
xn--bcher-kva.example b\u00fccher.example www.google.com www.youtube.com duckduckgo.com www.bing.com
yandex.ru pixabay.com ecosia.org www.facebook.com localhost 1.2.0.192.in-addr.arpa""".split()
from urllib.parse import quote
for h in HOSTS:
    for q in ["", "&qtype=AAAA", "&qtype=HTTPS"]:
        add("chk", "GET", f"{F}/check_host?name={quote(h)}{q}")
for q in ["name=", "", "name=blocked.example&qtype=BAD", "name=cl.example&client=192.0.2.200",
          "name=blocked.example.", "name=mx.example&qtype=MX", "name=blocked.example&qtype=1",
          "name=cl.example&client=bad%20id", "name=blocked.example&qtype=TYPE65", "name=a%20b"]:
    add("chk-odd", "GET", f"{F}/check_host?{q}")
add("rules-clear", "POST", f"{F}/set_rules", {"rules": None})
add("flt-del", "POST", f"{F}/remove_url", {"url": L + "two.txt"})
add("flt-del-missing", "POST", f"{F}/remove_url", {"url": "http://nope.example/"})
add("flt-del-w", "POST", f"{F}/remove_url", {"url": L + "allow.txt", "whitelist": True})
add("flt-status", "GET", f"{F}/status")

# Safe search and blocked services.
SS = dict(enabled=True, bing=True, duckduckgo=True, ecosia=True, google=True, pixabay=True, yandex=True, youtube=True)
add("ss-on", "PUT", f"{C}/safesearch/settings", SS)
add("ss-status", "GET", f"{C}/safesearch/status")
for h in ["www.google.com", "www.google.co.id", "www.youtube.com", "duckduckgo.com", "www.bing.com",
          "yandex.ru", "pixabay.com", "ecosia.org", "example.org"]:
    add("ss-chk", "GET", f"{F}/check_host?name={h}")
    add("ss-chk6", "GET", f"{F}/check_host?name={h}&qtype=AAAA")
add("ss-part", "PUT", f"{C}/safesearch/settings", {**SS, "google": False})
add("ss-chk", "GET", f"{F}/check_host?name=www.google.com")
add("ss-types", "PUT", f"{C}/safesearch/settings", {"enabled": 1})
DAY = {"start": 0, "end": 86400000}
for b in [{"ids": ["facebook", "youtube"], "schedule": {"time_zone": "UTC"}},
          {"ids": ["nosuch"], "schedule": {"time_zone": "UTC"}},
          {"ids": ["facebook"], "schedule": {"time_zone": "Nope/Nope"}},
          {"ids": ["facebook"], "schedule": {"time_zone": "Asia/Jakarta", "mon": DAY}},
          {"ids": ["facebook"], "schedule": {"time_zone": "UTC", "mon": {"start": 5, "end": 1}}},
          {"ids": ["facebook"], "schedule": {"time_zone": "UTC", "mon": {"start": -60000, "end": 60000}}},
          {"ids": ["facebook"], "schedule": {"time_zone": "UTC", "mon": {"start": 61000, "end": 120000}}},
          {"ids": ["facebook"], "schedule": {"time_zone": "UTC", "mon": {"start": 0, "end": 99999999999}}},
          {"ids": [], "schedule": {}}, {"ids": ["facebook", "tiktok"]},
          {"ids": ["facebook"], "schedule": {"time_zone": "Local"}}]:
    add("svc-upd", "PUT", f"{C}/blocked_services/update", b)
    add("svc-get", "GET", f"{C}/blocked_services/get")
    add("svc-chk", "GET", f"{F}/check_host?name=www.facebook.com")

# DNS configuration.
base = {"upstream_dns": ["127.0.0.1:15398"], "bootstrap_dns": ["127.0.0.1:15398"]}
for b in [{}, base, {"cache_size": 1024}, {"cache_size": 0}, {"cache_enabled": True}, {"cache_size": -1},
          {"cache_size": 4294967296}, {"cache_ttl_min": 100, "cache_ttl_max": 10}, {"cache_ttl_min": 10, "cache_ttl_max": 100},
          {"cache_enabled": True, "cache_size": 1048576}, {"cache_optimistic": True},
          {"upstream_mode": "parallel"}, {"upstream_mode": "fastest_addr"}, {"upstream_mode": "x"},
          {"upstream_mode": ""}, {"upstream_mode": "load_balance"}, {"blocking_mode": "nxdomain"},
          {"blocking_mode": "refused"}, {"blocking_mode": "null_ip"}, {"blocking_mode": "custom_ip"},
          {"blocking_mode": "custom_ip", "blocking_ipv4": "192.0.2.1", "blocking_ipv6": "2001:db8::1"},
          {"blocking_mode": "custom_ip", "blocking_ipv4": "2001:db8::1", "blocking_ipv6": "192.0.2.1"},
          {"blocking_mode": "custom_ip", "blocking_ipv4": "bad"}, {"blocking_mode": "x"}, {"blocking_mode": "default"},
          {"blocked_response_ttl": 60}, {"blocked_response_ttl": -1}, {"ratelimit": 30}, {"ratelimit": "a"},
          {"ratelimit_subnet_len_ipv4": 33}, {"ratelimit_subnet_len_ipv4": 24, "ratelimit_subnet_len_ipv6": 64},
          {"ratelimit_subnet_len_ipv6": 129}, {"ratelimit_whitelist": ["192.0.2.1"]}, {"ratelimit_whitelist": ["x"]},
          {"edns_cs_enabled": True, "edns_cs_use_custom": True, "edns_cs_custom_ip": "192.0.2.0"},
          {"edns_cs_use_custom": True, "edns_cs_custom_ip": ""}, {"edns_cs_custom_ip": "zz"},
          {"dnssec_enabled": True}, {"disable_ipv6": True}, {"resolve_clients": False},
          {"use_private_ptr_resolvers": True, "local_ptr_upstreams": ["127.0.0.1:15398"]},
          {"use_private_ptr_resolvers": True, "local_ptr_upstreams": ["8.8.8.8"]},
          {"use_private_ptr_resolvers": False}, {"upstream_timeout": 0}, {"upstream_timeout": 5},
          {"protection_enabled": False}, {"protection_enabled": True}, {"fallback_dns": ["127.0.0.1:15397"]},
          {"fallback_dns": ["#c"]}, {"fallback_dns": []}, {"bootstrap_dns": []}, {"bootstrap_dns": ["dns.example"]},
          {"bootstrap_dns": ["tls://dns.example"]}, {"upstream_dns": []}, {"upstream_dns": ["bad://x"]},
          {"upstream_dns": ["[/a.example/]127.0.0.1:15397", "127.0.0.1:15398", "# comment"]},
          {"upstream_dns": ["[/a.example/127.0.0.1"]}, {"upstream_dns": ["[/a.example/]#", "127.0.0.1:15398"]},
          {"upstream_dns": ["sdns://bad"]}, {"upstream_dns": ["h3://dns.example/dns-query", "quic://dns.example", "tls://dns.example", "https://dns.example/dns-query", "tcp://127.0.0.1:53"]},
          {"upstream_dns": ["127.0.0.1:15399"]}, {"upstream_dns": ["not valid host"]}, {"upstream_dns": ["127.0.0.1:99999"]},
          {"upstream_dns": "x"}, {"upstream_dns": [1]}, base]:
    add("dns-set", "POST", f"{C}/dns_config", b)
    add("dns-get", "GET", f"{C}/dns_info")
for b in [{"upstream_dns": ["127.0.0.1:1"], "bootstrap_dns": []}, {"upstream_dns": ["bad://x"]},
          {"upstream_dns": ["# only comment"]}, {"upstream_dns": ["[/x.example/]127.0.0.1:1"]},
          {"fallback_dns": ["127.0.0.1:1"], "upstream_dns": []}, {"private_upstream": ["127.0.0.1:1"], "upstream_dns": []},
          {"upstream_dns": ["sdns://zz"]}]:
    add("ups-test", "POST", f"{C}/test_upstream_dns", b)
for b in [{"enabled": False, "duration": 0}, {"enabled": True}, {"enabled": True, "duration": 5}, {"enabled": 1}]:
    add("prot", "POST", f"{C}/protection", b)
    add("prot-info", "GET", f"{C}/dns_info")
add("cache-clear", "POST", f"{C}/cache_clear")

# Access lists.
for b in [{"allowed_clients": ["192.0.2.1", "192.0.2.0/24", "cli-1"], "disallowed_clients": [], "blocked_hosts": ["x.example"]},
          {"allowed_clients": [], "disallowed_clients": ["192.0.2.7", "2001:db8::/32", "bad-client"], "blocked_hosts": ["version.bind", "||y.example^"]},
          {"allowed_clients": ["a"], "disallowed_clients": ["a"], "blocked_hosts": []},
          {"allowed_clients": ["a", "a"], "disallowed_clients": [], "blocked_hosts": []},
          {"allowed_clients": ["bad id!"], "disallowed_clients": [], "blocked_hosts": []},
          {"allowed_clients": ["", ""], "disallowed_clients": [], "blocked_hosts": []},
          {"allowed_clients": [], "disallowed_clients": [], "blocked_hosts": ["h", "h"]}, {}]:
    add("acc-set", "POST", f"{C}/access/set", b)
    add("acc-get", "GET", f"{C}/access/list")

# Clients.
K = f"{C}/clients"
def cl(**k):
    c = dict(name="c1", ids=["192.0.2.50"], use_global_settings=True, filtering_enabled=False, parental_enabled=False,
             safebrowsing_enabled=False, use_global_blocked_services=True, blocked_services=[], upstreams=[], tags=[])
    c.update(k); return c
for c in [cl(), cl(), cl(name="c2", ids=["192.0.2.50"]), cl(name="c2", ids=["192.0.2.0/28", "aa:bb:cc:dd:ee:ff", "my-id", "2001:db8::5"]),
          cl(name="", ids=["192.0.2.51"]), cl(name="c3", ids=[]), cl(name="c3", ids=["bad id"]), cl(name="c3", ids=[""]),
          cl(name="c3", ids=["c3"], tags=["device_phone", "user_admin"]), cl(name="c4", ids=["c4"], tags=["nope"]),
          cl(name="c4", ids=["c4"], upstreams=["127.0.0.1:15397"], upstreams_cache_enabled=True, upstreams_cache_size=100),
          cl(name="c5", ids=["c5"], upstreams=["bad://"]), cl(name="c5", ids=["c5"], use_global_settings=False, safe_search=SS),
          cl(name="c6", ids=["c6"], use_global_blocked_services=False, blocked_services=["facebook"], blocked_services_schedule={"time_zone": "UTC", "sun": DAY}),
          cl(name="c7", ids=["c7"], blocked_services=["zzz"]), cl(name="c8", ids=["c8"], ignore_querylog=True, ignore_statistics=False),
          cl(name="c9", ids=["C9-UPPER"]), cl(name="C1", ids=["dup"]), cl(name="c10", ids=["AA-BB-CC-DD-EE-01"]), cl(name=5)]:
    add("cl-add", "POST", f"{K}/add", c)
add("cl-list", "GET", K)
for b in [{"name": "c1", "data": cl(name="c1-new", ids=["192.0.2.52"])}, {"name": "none", "data": cl(name="q")},
          {"name": "", "data": cl()}, {"name": "c1-new", "data": cl(name="c3", ids=["zz"])},
          {"name": "c1-new", "data": cl(name="c1-new", ids=["c3"])}, {"name": "c8", "data": cl(name="c8", ids=["c8"])}]:
    add("cl-upd", "POST", f"{K}/update", b)
add("cl-list", "GET", K)
for ids in [["192.0.2.52", "my-id", "192.0.2.3", "nope", "aa:bb:cc:dd:ee:ff"], [], ["192.0.2.7", ""], ["2001:db8::5"]]:
    add("cl-search", "POST", f"{K}/search", {"clients": [{"id": i} for i in ids]})
for n in ["c1-new", "c1-new", "", "c2"]:
    add("cl-del", "POST", f"{K}/delete", {"name": n})
add("chk-client", "GET", f"{F}/check_host?name=www.facebook.com&client=c6")
add("chk-client-ss", "GET", f"{F}/check_host?name=www.google.com&client=c5")
add("cl-list", "GET", K)

# Query log and statistics.
Q = f"{C}/querylog"
full = {"enabled": True, "interval": 86400000, "anonymize_client_ip": False, "ignored": [], "ignored_enabled": True}
for u in [{}, {"interval": 1}, {"interval": 3600000}, {"interval": 21600000}, {"interval": 31536000001}, {"anonymize_client_ip": True},
          {"ignored": ["a.example", "a.example"]}, {"ignored": ["a.example", "*.B.example"]}, {"ignored": [""]}, {"ignored": ["||x^"]},
          {"enabled": None}, {"anonymize_client_ip": None}, {"ignored_enabled": None}, {"interval": 1.5}]:
    add("ql-set", "PUT", f"{Q}/config/update", {**full, **u}); add("ql-get", "GET", f"{Q}/config")
sf = {"enabled": True, "interval": 86400000, "ignored": [], "ignored_enabled": True}
for u in [{}, {"interval": 1}, {"interval": 3600000}, {"interval": 7776000000}, {"interval": 31536000001}, {"interval": 5400000},
          {"ignored": ["a", "a"]}, {"ignored": ["A.example"]}, {"enabled": None}, {"ignored_enabled": None}, {"enabled": False}, {}]:
    add("st-set", "PUT", f"{C}/stats/config/update", {**sf, **u}); add("st-get", "GET", f"{C}/stats/config")
add("st", "GET", f"{C}/stats")
for q in ["recent=3600000", "recent=0", "recent=x", "recent=86400000", "recent=1", "recent=99999999999999", "recent=-1"]:
    add("st-recent", "GET", f"{C}/stats?{q}")
for q in ["limit=5", "limit=x", "limit=-1", "limit=0", "offset=x", "offset=-1", "older_than=x", "older_than=2025-01-01T00:00:00Z",
          "response_status=all", "response_status=zz", "response_status=filtered", "search=%22a%22", "search=a", "reason=x", "limit=5&offset=3",
          "limit=999999999999999999999"]:
    add("ql-q", "GET", f"{Q}?{q}")

# Profile, TLS, mobile configuration.
for b in [{"language": "id", "theme": "dark"}, {"language": "zz", "theme": "auto"}, {"language": "en", "theme": "blue"},
          {"language": "", "theme": "auto"}, {"language": "en", "theme": ""}, {"language": "en", "theme": "auto", "name": "x"}, {"theme": 1}]:
    add("prof-set", "PUT", f"{C}/profile/update", b); add("prof-get", "GET", f"{C}/profile")
T = f"{C}/tls"
tls = dict(enabled=True, server_name="dns.example.com", force_https=False, port_https=15443, port_dns_over_tls=15853,
           port_dns_over_quic=15853, certificate_chain=B64(CERT), private_key=B64(KEY))
for u in [{}, {"certificate_chain": "!!"}, {"private_key": "!!"}, {"certificate_chain": B64("x")}, {"private_key": B64("x")},
          {"private_key": ""}, {"certificate_chain": ""}, {"server_name": "other.example"}, {"port_https": 13000}, {"port_dns_over_tls": 15443},
          {"port_https": 70000}, {"certificate_path": HERE + "/cert.pem"}, {"certificate_chain": "", "private_key": "", "certificate_path": HERE + "/cert.pem", "private_key_path": HERE + "/key.pem"},
          {"certificate_chain": "", "certificate_path": "/none"}, {"enabled": False}, {"serve_plain_dns": False}, {"serve_plain_dns": False, "enabled": False},
          {"port_dnscrypt": 15553}, {"private_key_saved": True, "private_key": ""}, {"server_name": "bad name"}]:
    add("tls-val", "POST", f"{T}/validate", {**tls, **u})
for p in ["doh", "dot"]:
    for q in ["", "?host=dns.example.com", "?host=dns.example.com&client_id=cli-1", "?host=dns.example.com&client_id=bad%20id", "?host=", "?host=bad%20host"]:
        add("mob", "GET", f"/apple/{p}.mobileconfig{q}"); add("mob-noauth", "GET", f"/apple/{p}.mobileconfig{q}", auth=False)
add("tls-set-off", "POST", f"{T}/configure", {**tls, "enabled": False})
add("tls-status", "GET", f"{T}/status")
add("ver", "POST", f"{C}/version.json", {"recheck_now": False}); add("ver-get", "GET", f"{C}/version.json")
add("ver-bad", "POST", f"{C}/version.json", "{"); add("ver-noauth", "GET", f"{C}/version.json", auth=False)

# DHCP validation paths. No server is ever enabled here.
D = f"{C}/dhcp"
v4 = {"gateway_ip": "192.0.2.1", "subnet_mask": "255.255.255.0", "range_start": "192.0.2.10", "range_end": "192.0.2.20", "lease_duration": 3600}
for b in [{"enabled": False, "interface_name": "lo", "v4": v4}, {"enabled": True, "interface_name": "nope0", "v4": v4},
          {"enabled": False, "interface_name": "lo", "v4": {**v4, "range_start": "192.0.2.30"}},
          {"enabled": False, "interface_name": "lo", "v4": {**v4, "gateway_ip": "198.51.100.1"}},
          {"enabled": False, "interface_name": "lo", "v4": {**v4, "subnet_mask": "1.2.3.4"}},
          {"enabled": False, "interface_name": "lo", "v4": {**v4, "range_start": "x"}},
          {"enabled": False, "interface_name": "lo", "v6": {"range_start": "2001:db8::1", "lease_duration": 60}},
          {"enabled": False, "interface_name": "lo", "v6": {"range_start": "192.0.2.1"}}, {"enabled": 7}]:
    add("dhcp-set", "POST", f"{D}/set_config", b); add("dhcp-st", "GET", f"{D}/status")
ls = {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.0.2.15", "hostname": "host-1"}
for p, b in [("add", ls), ("add", ls), ("add", {**ls, "mac": "bad"}), ("add", {**ls, "ip": "bad"}), ("add", {**ls, "ip": "198.51.100.3", "mac": "aa:bb:cc:dd:ee:02"}),
             ("add", {**ls, "ip": "192.0.2.16", "mac": "aa:bb:cc:dd:ee:03", "hostname": "bad host!"}), ("add", {"mac": "aa:bb:cc:dd:ee:04", "ip": "192.0.2.17", "hostname": ""}),
             ("add", {**ls, "ip": "2001:db8::9", "mac": "aa:bb:cc:dd:ee:05"}), ("add", {**ls, "ip": "192.0.2.1", "mac": "aa:bb:cc:dd:ee:06", "hostname": "gw"}),
             ("update", {**ls, "hostname": "host-2"}), ("update", {**ls, "mac": "aa:bb:cc:dd:ee:99"}), ("update", {**ls, "ip": "192.0.2.18", "hostname": "host-2"}),
             ("remove", {**ls, "ip": "192.0.2.18", "hostname": "host-2"}), ("remove", ls)]:
    add(f"dhcp-{p}", "POST", f"{D}/{p}_static_lease", b); add("dhcp-st", "GET", f"{D}/status")
add("dhcp-find", "POST", f"{D}/find_active_dhcp", {"interface": "nope0"})
add("dhcp-find-empty", "POST", f"{D}/find_active_dhcp", {"interface": ""})
add("dhcp-reset", "POST", f"{D}/reset"); add("dhcp-st", "GET", f"{D}/status")
add("install-addr", "GET", f"{C}/install/get_addresses"); add("install-chk", "POST", f"{C}/install/check_config", {})

# Final state of everything, so a silent state change shows.
for p in GETS:
    add("final-" + slug(p), "GET", f"{C}/{p}")
# Rate limiting last: it blocks the client address for logins.
for _ in range(7):
    add("login-limit", "POST", f"{C}/login", {"name": "admin", "password": "no"}, auth=False)

with open(HERE + "/http.jsonl", "w") as f:
    for c in out:
        f.write(json.dumps(c, ensure_ascii=False) + "\n")
print(len(out), "cases")
