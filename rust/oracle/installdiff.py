#!/usr/bin/env python3
"""Compare the first-run (installation) flow of two AdGuard Home binaries.

Usage: rust/oracle/installdiff.py <reference binary> <binary under test> [-v]

Each run gets its own user and network namespace with the same addresses and
no route to the outside, so both binaries see the same machine and nothing on
the real one can change.  Requests never set `autofix` or `set_static_ip`.
"""
import base64, concurrent.futures, hashlib, http.client, json, os, pathlib, re, signal, socket, stat
import struct, subprocess, sys, tempfile, time

GOOD = {"language": "en", "username": "admin", "password": "test-password-1",
        "web": {"ip": "127.0.0.1", "port": 13080}, "dns": {"ip": "127.0.0.1", "port": 15353}}
CHECK = {"web": {"ip": "127.0.0.1", "port": 13080, "autofix": False},
         "dns": {"ip": "127.0.0.1", "port": 15353, "autofix": False}, "set_static_ip": False}
AUTH = {"Authorization": "Basic " + base64.b64encode(b"admin:test-password-1").decode()}


def with_(base, **kw):
    out = json.loads(json.dumps(base))
    for key, val in kw.items():
        *path, last = key.split("__")
        cur = out
        for p in path:
            cur = cur[p]
        cur[last] = val
    return out


def request(port, method, path, body=None, headers=None):
    head = dict(headers or {})
    if body is not None:
        body = body if isinstance(body, str) else json.dumps(body)
        head.setdefault("Content-Type", "application/json")
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request(method, path, body, head)
        r = c.getresponse()
        data = r.read()
        c.close()
    except OSError as err:
        return {"error": type(err).__name__}
    heads = sorted((k, v) for k, v in r.getheaders() if k not in ("Date", "Last-Modified"))
    text = data.decode(errors="replace")
    if '"start_time"' in text:
        # The number of digits in the start time changes the length.
        heads = [h for h in heads if h[0] != "Content-Length"]
    if len(data) > 4000:
        text = f"{len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}"
    return {"status": r.status, "headers": heads, "body": text}


def dns(name, port=15353):
    q = struct.pack(">6H", 7, 0x100, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0\0\1\0\1"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(q, ("127.0.0.1", port))
        return s.recv(4096).hex()
    except OSError as err:
        return type(err).__name__


def wait_port(port, up=True, limit=15):
    end = time.time() + limit
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            if up:
                return
        except OSError:
            if not up:
                return
        time.sleep(0.02)


def tree(root):
    out = []
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        out.append(f"{stat.filemode(st.st_mode)} {p.relative_to(root)}")
    return out


def normal(text):
    text = re.sub(r"\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}", "<bcrypt>", text)
    text = re.sub(r"uid: [0-9a-f-]{36}", "uid: <uuid>", text)
    return re.sub(r'(start_time\\?":)[\d.]+', r"\1<time>", text)


def in_order(answer):
    """Sort the runtime clients, which Go lists in the random order of a map."""
    if "body" in answer:
        body = json.loads(answer["body"])
        body["auto_clients"].sort(key=lambda c: c["ip"])
        answer["body"] = json.dumps(body)
    return answer


def inner(binary, scenario):
    """Run one scenario inside the namespace and print its transcript."""
    sh = lambda *a: subprocess.run(a, check=True)
    sh("ip", "link", "set", "lo", "up")
    sh("ip", "link", "add", "d0", "address", "02:00:00:00:00:01", "type", "dummy")
    sh("ip", "addr", "add", "192.0.2.10/24", "dev", "d0")
    sh("ip", "addr", "add", "2001:db8::10/64", "dev", "d0", "nodad")
    sh("ip", "link", "set", "d0", "up")
    log = []
    began = time.time()

    def say(name, val):
        if os.environ.get("TIMES"):
            print(f"{time.time() - began:6.2f} {name[:90]}", file=sys.stderr)
        log.append([name, val])

    busy_tcp = socket.create_server(("127.0.0.1", 14001))
    busy_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    busy_udp.bind(("127.0.0.1", 14002))
    # The same path in both runs, because paths end up in answers and in the config.
    sh("mount", "-t", "tmpfs", "tmpfs", "/mnt")
    work = pathlib.Path("/mnt/work")
    work.mkdir(mode=0o755)
    args = [binary, "-w", str(work), "--no-check-update"]
    web = 3000
    if scenario == "flag":
        web = 13000
        args += ["--web-addr", "127.0.0.1:13000"]
    start = lambda: subprocess.Popen(args, stdout=open("/mnt/log", "a"), stderr=subprocess.STDOUT)
    proc = start()
    wait_port(web)

    for path in ["/", "/index.html", "/login.html", "/install.html", "/nope", "/control/status", "/control/nope",
                 "/control/install/get_addresses", "/control/login", "/dns-query", "/apple/doh.mobileconfig", "/install.xyz"]:
        say("GET " + path, request(web, "GET", path))
    for path in ["get_addresses", "check_config", "configure"]:
        for method in ["PUT", "HEAD"] + (["POST"] if path == "get_addresses" else ["GET"]):
            say(f"{method} {path}", request(web, method, "/control/install/" + path))
    checks = [CHECK, "{", "", "[]", "null", "{}", '{"web":{"port":70000}}', '{"dns":{"ip":"bad"}}', '{"web":{"ip":1}}']
    for lang in ["en", "xx", "EN", "zh-cn"]:
        checks.append(with_(CHECK, language=lang))
    for ip in ["127.0.0.1", "0.0.0.0", "::", "::1", "192.0.2.10", "2001:db8::10", "198.51.100.1", "fe80::1", ""]:
        checks += [with_(CHECK, dns__ip=ip), with_(CHECK, web__ip=ip)]
    for port in [0, web, 13080, 14001, 14002, 15353]:
        checks += [with_(CHECK, dns__port=port), with_(CHECK, web__port=port)]
    checks += [with_(CHECK, dns__port=0, web__port=0), with_(CHECK, dns__port=14001, web__port=14001)]
    for body in checks:
        say(f"check {json.dumps(body)}", request(web, "POST", "/control/install/check_config", body))
    say("check text/plain", request(web, "POST", "/control/install/check_config", CHECK, {"Content-Type": "text/plain"}))
    bads = ["{", "", "[]", "{}", with_(GOOD, password="short"), with_(GOOD, password="ééééééé"), with_(GOOD, language="xx"),
            with_(GOOD, web__port=0), with_(GOOD, dns__port=0), with_(GOOD, web__port=14001), with_(GOOD, dns__port=14001),
            with_(GOOD, dns__port=14002), with_(GOOD, web__ip="198.51.100.1"), with_(GOOD, dns__ip="198.51.100.1"),
            with_(GOOD, web__ip=""), with_(GOOD, password="x" * 73), with_(GOOD, dns__ip="bad")]
    for body in bads:
        say(f"configure {json.dumps(body)}", request(web, "POST", "/control/install/configure", body))
    say("files before", tree(work))

    good = with_(GOOD, web__port=web, language="de") if scenario == "sameport" else GOOD
    if scenario == "nouser":
        good = with_(GOOD, username="", language="")
    new = good["web"]["port"]
    # With no route outside, starting needs no answer from any upstream.
    say("configure good", request(web, "POST", "/control/install/configure", good))
    if scenario == "nouser":
        # AdGuard Home refuses an empty user name, and stays in the first run.
        say("still first run", request(web, "GET", "/"))
        say("files after refusal", tree(work))
        # The refusal must leave the wizard usable.
        say("configure after refusal", request(web, "POST", "/control/install/configure", GOOD))
        new = GOOD["web"]["port"]
    wait_port(new)
    if new != web:
        wait_port(web, up=False)
        say("old port", request(web, "GET", "/"))
    for path in ["/", "/install.html", "/login.html", "/control/status", "/control/install/get_addresses"]:
        say("after GET " + path, request(new, "GET", path))
        say("after auth GET " + path, request(new, "GET", path, headers=AUTH))
    say("configure again", request(new, "POST", "/control/install/configure", GOOD, AUTH))
    for path in ["dns_info", "profile", "filtering/status", "clients", "tls/status", "querylog/config", "stats/config",
                 "access/list", "dhcp/status", "safesearch/status"]:
        got = request(new, "GET", "/control/" + path, headers=AUTH)
        say("after " + path, in_order(got) if path == "clients" else got)
    say("rules", request(new, "POST", "/control/filtering/set_rules", {"rules": ["||blocked.example^"]}, AUTH))
    say("dns blocked", dns("blocked.example"))
    say("dns localhost", dns("localhost"))
    proc.send_signal(signal.SIGTERM)
    say("exit", proc.wait(20))
    say("config", (work / "AdGuardHome.yaml").read_text())
    say("files after", tree(work))
    proc = start()
    wait_port(new)
    say("restart status", request(new, "GET", "/control/status", headers=AUTH))
    say("restart dns", dns("blocked.example"))
    proc.send_signal(signal.SIGINT)
    say("restart exit", proc.wait(20))
    print(json.dumps([[n, json.loads(normal(json.dumps(v)))] for n, v in log]))


def run(binary, scenario):
    cmd = ["unshare", "-rnm", sys.executable, os.path.abspath(__file__), "--inner", os.path.abspath(binary), scenario]
    if subprocess.run(["unshare", "-rnm", "true"], capture_output=True).returncode != 0:
        cmd = ["rootlesskit", "unshare", "-nm", sys.executable, os.path.abspath(__file__), "--inner", os.path.abspath(binary), scenario]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=110)
    if p.returncode:
        raise SystemExit(f"{binary} {scenario}:\n{p.stderr}")
    return json.loads(p.stdout)


def main():
    if sys.argv[1] == "--inner":
        return inner(*sys.argv[2:4])
    ref, test = sys.argv[1:3]
    scenarios = ["default", "flag", "sameport", "nouser"]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        got = {(b, s): pool.submit(run, b, s) for s in scenarios for b in {ref, test}}
        # The reference runs twice, so that values that change on their own show up as such.
        again = {s: pool.submit(run, ref, s) for s in scenarios}
        bad = total = 0
        for s in scenarios:
            a, b, c = got[ref, s].result(), got[test, s].result(), again[s].result()
            if len(a) != len(b):
                bad += 1
                print(f"{s}: {len(a)} steps against {len(b)}")
            for (name, x), (_, y), (_, z) in zip(a, b, c):
                total += 1
                if x != z:
                    print(f"{s}: {name}: UNSTABLE in the reference\n  {x}\n  {z}")
                    bad += 1
                elif x != y:
                    bad += 1
                    print(f"{s}: {name}\n  reference: {x}\n  test:      {y}")
                elif "-v" in sys.argv:
                    print(f"{s}: {name}: {str(x)[:300]}")
    print(f"{total} steps, {bad} differences")
    return bad > 0


if __name__ == "__main__":
    sys.exit(main())
