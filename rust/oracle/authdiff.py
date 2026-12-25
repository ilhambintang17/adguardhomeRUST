#!/usr/bin/env python3
"""Compare authentication, session cookies, and sessions.db persistence across two binaries.

Usage: python3 rust/oracle/authdiff.py <reference binary> <binary under test> [-v]
"""
import base64, concurrent.futures, http.client, json, pathlib, re, signal, socket
import subprocess, sys, tempfile, time

SEED_CONF = """schema_version: 35
http: {{address: "127.0.0.1:{web}", session_ttl: 720h}}
users:
- name: admin
  password: {bcrypt_hash}
auth_attempts: 5
block_auth_min: 15
dns:
  bind_hosts: ["127.0.0.1"]
  port: {dns}
  upstream_dns: ["127.0.0.1:{stub}"]
  bootstrap_dns: ["127.0.0.1:{stub}"]
  use_private_ptr_resolvers: false
  ratelimit: 0
querylog: {{enabled: false}}
statistics: {{enabled: false}}
filtering: {{protection_enabled: false}}
"""

# bcrypt hash from rust/app-inputs/seed.yaml for "test-password-1"
HASH = "$2a$04$1W.2kcqb2JjeegvXyxHlauJwxhoOm73CrNrhVodTqQC536xLX9qFO"


def pick_ports(n=3):
    socks = []
    ports = []
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        ports.append(s.getsockname()[1])
        socks.append(s)
    for s in socks:
        s.close()
    return ports


def wait_port(port, limit=15):
    end = time.time() + limit
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"port {port} did not open")


def req(port, method, path, body=None, headers=None):
    head = dict(headers or {})
    if body is not None:
        if not isinstance(body, str):
            body = json.dumps(body)
        head.setdefault("Content-Type", "application/json")
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(method, path, body, head)
    r = c.getresponse()
    data = r.read().decode(errors="replace")
    hdrs = []
    cookie_val = None
    for k, v in sorted(r.getheaders()):
        if k.lower() in ("date", "last-modified"):
            continue
        if k.lower() == "set-cookie":
            m = re.search(r"agh_session=([^;]*)", v)
            if m and m.group(1):
                cookie_val = m.group(1)
            v = re.sub(r"agh_session=[0-9a-f]+", "agh_session=<token>", v)
            v = re.sub(r"Expires=[^;]+", "Expires=<time>", v)
        hdrs.append((k, v))
    c.close()
    if '"start_time"' in data:
        hdrs = [h for h in hdrs if h[0].lower() != "content-length"]
        data = re.sub(r'"start_time":[\d.]+', '"start_time":<time>', data)
    data = re.sub(r":\d+", ":<port>", data)
    return {"status": r.status, "headers": hdrs, "body": data}, cookie_val


def run_one(binary):
    import bcrypt  # fallback check not required if hash is precomputed
    raise NotImplementedError


def make_hash(binary):
    """Generate a known bcrypt hash via Go's install flow or fixed hash if valid."""
    return None


def exercise(binary, pw_hash):
    work = pathlib.Path(tempfile.mkdtemp(prefix="aghauth"))
    web, dns_p, stub_p = pick_ports(3)
    conf = work / "AdGuardHome.yaml"
    conf.write_text(SEED_CONF.format(web=web, dns=dns_p, stub=stub_p, bcrypt_hash=pw_hash))
    args = [binary, "-c", str(conf), "-w", str(work), "--no-check-update", "--no-permcheck"]
    log = []

    def start():
        p = subprocess.Popen(args, stdout=open(work / "log", "a"), stderr=subprocess.STDOUT)
        wait_port(web)
        return p

    try:
        proc = start()
        basic_ok = "Basic " + base64.b64encode(b"admin:test-password-1").decode()
        basic_bad = "Basic " + base64.b64encode(b"admin:wrong").decode()

        log.append(("unauth-status", req(web, "GET", "/control/status")[0]))
        log.append(("unauth-root", req(web, "GET", "/")[0]))
        log.append(("public-login", req(web, "GET", "/login.html")[0]["status"]))
        log.append(("basic-bad", req(web, "GET", "/control/status", headers={"Authorization": basic_bad})[0]))
        log.append(("basic-ok", req(web, "GET", "/control/status", headers={"Authorization": basic_ok})[0]))

        res_bad, _ = req(web, "POST", "/control/login", {"name": "admin", "password": "wrong"})
        log.append(("login-bad", res_bad))

        res_ok, tok = req(web, "POST", "/control/login", {"name": "admin", "password": "test-password-1"})
        log.append(("login-ok", res_ok))
        assert tok and len(tok) == 32, f"unexpected session token: {tok!r}"

        cookie_hdr = {"Cookie": f"agh_session={tok}"}
        log.append(("cookie-status", req(web, "GET", "/control/status", headers=cookie_hdr)[0]))
        log.append(("cookie-profile", req(web, "GET", "/control/profile", headers=cookie_hdr)[0]))
        log.append(("cookie-login-redirect", req(web, "GET", "/login.html", headers=cookie_hdr)[0]))
        log.append(("sessions-db-exists", (work / "data" / "sessions.db").exists()))

        proc.send_signal(signal.SIGTERM)
        proc.wait(15)

        proc = start()
        log.append(("restart-cookie-status", req(web, "GET", "/control/status", headers=cookie_hdr)[0]))
        log.append(("logout", req(web, "GET", "/control/logout", headers=cookie_hdr)[0]))
        log.append(("after-logout-status", req(web, "GET", "/control/status", headers=cookie_hdr)[0]))

        # Trigger rate limit after repeated wrong logins
        rl = []
        for _ in range(7):
            rl.append(req(web, "POST", "/control/login", {"name": "admin", "password": "wrong"})[0]["status"])
        log.append(("ratelimit-statuses", rl))
        log.append(("ratelimit-blocked-429", req(web, "POST", "/control/login", {"name": "admin", "password": "test-password-1"})[0]["status"]))

        proc.send_signal(signal.SIGTERM)
        proc.wait(15)
        return log, work / "data" / "sessions.db"
    finally:
        pass


def get_valid_hash(ref_bin):
    """Extract a genuine bcrypt hash generated by the reference binary via install configure."""
    work = pathlib.Path(tempfile.mkdtemp(prefix="aghseed"))
    web, dns_p = pick_ports(2)
    proc = subprocess.Popen([ref_bin, "-w", str(work), "--no-check-update", "--no-permcheck",
                             "--web-addr", f"127.0.0.1:{web}"],
                            stdout=open(work / "log", "w"), stderr=subprocess.STDOUT)
    try:
        wait_port(web)
        body = json.dumps({"language": "en", "username": "admin", "password": "test-password-1",
                           "web": {"ip": "127.0.0.1", "port": web},
                           "dns": {"ip": "127.0.0.1", "port": dns_p}})
        c = http.client.HTTPConnection("127.0.0.1", web, timeout=10)
        c.request("POST", "/control/install/configure", body, {"Content-Type": "application/json"})
        r = c.getresponse()
        r.read()
        assert r.status == 200, f"install configure failed: {r.status}"
        c.close()
        proc.send_signal(signal.SIGTERM)
        proc.wait(15)
        cfg = (work / "AdGuardHome.yaml").read_text()
        m = re.search(r"password:\s*(\$2[aby]\$\d\d\$[./A-Za-z0-9]{53})", cfg)
        assert m, f"bcrypt hash not found in config:\n{cfg}"
        return m.group(1)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        import shutil
        shutil.rmtree(work, ignore_errors=True)


def main():
    import shutil
    ref, test = sys.argv[1:3]
    verbose = "-v" in sys.argv
    pw_hash = HASH
    a, db_a = exercise(ref, pw_hash)
    b, db_b = exercise(test, pw_hash)
    ref2, db_r2 = exercise(ref, pw_hash)
    try:
        bad = 0
        for (k, va), (_, vb), (_, vr) in zip(a, b, ref2):
            if va != vr:
                print(f"UNSTABLE in reference on {k}: {va} != {vr}")
                bad += 1
            elif va != vb:
                print(f"DIFF on {k}:\n  ref:  {va}\n  test: {vb}")
                bad += 1
            elif verbose:
                print(f"OK {k}: {str(va)[:120]}")
        print(f"{len(a)} steps, {bad} differences")
        return 1 if bad else 0
    finally:
        for p in (db_a, db_b, db_r2):
            shutil.rmtree(p.parent.parent, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
