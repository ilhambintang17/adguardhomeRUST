#!/usr/bin/env python3
"""Compare bind_hosts [0.0.0.0, ::] and multi-IP UDP reply source addresses in an isolated network namespace.

Usage: python3 rust/oracle/netnsdiff.py <reference binary> <binary under test> [-v]
"""
import json, os, pathlib, signal, socket, struct, subprocess, sys, time

CONF = """schema_version: 35
http: {address: "127.0.0.1:13080", session_ttl: 720h}
users: []
dns:
  bind_hosts: ["0.0.0.0", "::"]
  port: 15353
  upstream_dns: ["127.0.0.1:15354"]
  bootstrap_dns: ["127.0.0.1:15354"]
  use_private_ptr_resolvers: false
  ratelimit: 0
querylog: {enabled: false}
statistics: {enabled: false}
filtering:
  protection_enabled: true
  filtering_enabled: true
  blocking_mode: default
user_rules: ["||blocked.example^"]
"""


def udp_exchange(af, dst_ip, port, name):
    q = struct.pack(">6H", 0x1234, 0x100, 1, 0, 0, 0)
    q += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0\0\1\0\1"
    s = socket.socket(af, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(q, (dst_ip, port))
        data, ancdata, flags, addr = s.recvmsg(4096, 1024)
        return {"len": len(data), "rcode": data[3] & 0x0f, "from_ip": addr[0], "hex": data.hex()}
    finally:
        s.close()


def inner(binary):
    sh = lambda *a: subprocess.run(a, check=True)
    sh("ip", "link", "set", "lo", "up")
    sh("ip", "link", "add", "d0", "address", "02:00:00:00:00:01", "type", "dummy")
    sh("ip", "addr", "add", "192.0.2.10/24", "dev", "d0")
    sh("ip", "addr", "add", "192.0.2.20/24", "dev", "d0")
    sh("ip", "addr", "add", "2001:db8::10/64", "dev", "d0", "nodad")
    sh("ip", "addr", "add", "2001:db8::20/64", "dev", "d0", "nodad")
    sh("ip", "link", "set", "d0", "up")
    sh("mount", "-t", "tmpfs", "tmpfs", "/mnt")
    work = pathlib.Path("/mnt/work")
    work.mkdir(mode=0o755)
    conf = work / "AdGuardHome.yaml"
    conf.write_text(CONF)
    proc = subprocess.Popen(
        [binary, "-c", str(conf), "-w", str(work), "--no-check-update", "--no-permcheck"],
        stdout=open("/mnt/log", "w"), stderr=subprocess.STDOUT,
    )
    end = time.time() + 15
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", 13080), 0.2).close()
            break
        except OSError:
            time.sleep(0.02)
    else:
        raise SystemExit("did not start:\n" + pathlib.Path("/mnt/log").read_text())

    out = {}
    for label, af, ip in [
        ("v4-lo", socket.AF_INET, "127.0.0.1"),
        ("v4-10", socket.AF_INET, "192.0.2.10"),
        ("v4-20", socket.AF_INET, "192.0.2.20"),
        ("v6-lo", socket.AF_INET6, "::1"),
        ("v6-10", socket.AF_INET6, "2001:db8::10"),
        ("v6-20", socket.AF_INET6, "2001:db8::20"),
    ]:
        out[label] = udp_exchange(af, ip, 15353, "blocked.example")

    proc.send_signal(signal.SIGTERM)
    out["exit"] = proc.wait(15)
    print(json.dumps(out))


def run(binary):
    cmd = ["unshare", "-rnm", sys.executable, os.path.abspath(__file__), "--inner", os.path.abspath(binary)]
    if subprocess.run(["unshare", "-rnm", "true"], capture_output=True).returncode != 0:
        cmd = ["rootlesskit", "unshare", "-nm", sys.executable, os.path.abspath(__file__), "--inner", os.path.abspath(binary)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if p.returncode:
        raise SystemExit(f"{binary}:\n{p.stderr}")
    return json.loads(p.stdout)


def main():
    if sys.argv[1] == "--inner":
        return inner(sys.argv[2])
    ref, test = sys.argv[1:3]
    a, b = run(ref), run(test)
    bad = 0
    for k in a:
        if a[k] != b.get(k):
            print(f"DIFF {k}:\n  ref:  {a[k]}\n  test: {b.get(k)}")
            bad += 1
        elif "-v" in sys.argv:
            print(f"OK {k}: {a[k]}")
    print(f"{len(a)} checks, {bad} differences")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
