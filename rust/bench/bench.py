#!/usr/bin/env python3
"""Compare AdGuard Home binaries: latency, throughput, CPU per query, and RSS.

Usage: rust/bench/bench.py name=binary [name=binary ...] [--rounds N] [--dur 2s]
                           [--lists synthetic|real|both] [--json out.json]

Binaries take turns inside each round, so that a change in machine load hits
all of them.  Reported numbers are medians over rounds.
"""
import argparse, json, os, pathlib, shutil, socket, statistics, subprocess, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
WEB, DNS, HTTPS, DOT, STUB = 13100, 15453, 13443, 15853, 15454
SCENARIOS = [("udp", "hit", 1), ("udp", "miss", 1), ("udp", "block", 1),
             ("udp", "hit", 32), ("udp", "miss", 32), ("udp", "block", 32), ("udp", "mixed", 32),
             ("tcp", "hit", 32), ("dot", "hit", 32), ("dot", "block", 32),
             ("doh", "hit", 32), ("doh", "block", 32)]

CONFIG = """schema_version: 35
http: {{address: "127.0.0.1:{WEB}", session_ttl: 720h}}
users: []
dns:
  bind_hosts: ["127.0.0.1"]
  port: {DNS}
  upstream_dns: ["127.0.0.1:{STUB}"]
  bootstrap_dns: ["127.0.0.1:{STUB}"]
  use_private_ptr_resolvers: false
  ratelimit: 0
  cache_enabled: true
  cache_size: 4194304
  upstream_mode: load_balance
tls:
  enabled: true
  server_name: dns.example.com
  port_https: {HTTPS}
  port_dns_over_tls: {DOT}
  port_dns_over_quic: 0
  certificate_path: {ROOT}/rust/app-inputs/cert.pem
  private_key_path: {ROOT}/rust/app-inputs/key.pem
querylog: {{enabled: true, file_enabled: true, interval: 24h, size_memory: 1000}}
statistics: {{enabled: true, interval: 24h}}
filters: [{filters}]
filtering: {{protection_enabled: true, filtering_enabled: true, blocking_mode: default, filters_update_interval: 0, blocked_response_ttl: 10}}
"""


def make_lists(kind, out):
    """Write filter files into out and return the names to ask for."""
    out.mkdir(parents=True)
    if kind == "synthetic":
        names = [f"ad{i}.blocked.example" for i in range(100000)]
        (out / "1.txt").write_text("".join(f"||{n}^\n" for n in names))
        return ["1"], names
    mod = subprocess.run(["go", "list", "-m", "-f", "{{.Dir}}", "github.com/AdguardTeam/urlfilter"],
                         cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
    names = []
    for i, name in enumerate(["adguard_sdn_filter.txt", "hosts", "easylist.txt"], 1):
        data = (pathlib.Path(mod) / "testdata" / name).read_text(errors="replace")
        (out / f"{i}.txt").write_text(data)
        for line in data.splitlines():
            if name == "hosts" and line.startswith("0.0.0.0 "):
                host = line.split()[1]
                if "." in host and not host[0].isdigit() and "_" not in host:
                    names.append(host)
    return ["1", "2", "3"], names


def stat(pid):
    rss = next(int(l.split()[1]) / 1024 for l in open(f"/proc/{pid}/status") if l.startswith("VmRSS"))
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return rss, (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")


class Server:
    def __init__(self, binary, lists, ids, base):
        self.dir = pathlib.Path(tempfile.mkdtemp(dir=base))
        shutil.copytree(lists, self.dir / "data" / "filters")
        flt = ", ".join(f'{{enabled: true, url: "https://example.org/{i}.txt", name: l{i}, id: {i}}}' for i in ids)
        conf = self.dir / "AdGuardHome.yaml"
        conf.write_text(CONFIG.format(filters=flt, **{k: globals()[k] for k in ("WEB", "DNS", "HTTPS", "DOT", "STUB", "ROOT")}))
        t = time.time()
        self.proc = subprocess.Popen([binary, "-c", conf, "-w", self.dir, "--no-check-update", "--no-permcheck"],
                                     stdout=open(self.dir / "log", "w"), stderr=subprocess.STDOUT)
        for port in (DNS, DOT, HTTPS):
            while True:
                try:
                    socket.create_connection(("127.0.0.1", port), 0.2).close()
                    break
                except OSError:
                    if self.proc.poll() is not None or time.time() - t > 30:
                        raise SystemExit(f"{binary} did not start:\n" + (self.dir / "log").read_text()[-2000:])
                    time.sleep(0.01)
        self.start = time.time() - t

    def stop(self):
        self.proc.terminate()
        self.proc.wait(20)
        shutil.rmtree(self.dir)


def load(tool, names, proto, kind, c, dur, once=0):
    port = {"udp": DNS, "tcp": DNS, "dot": DOT, "doh": HTTPS}[proto]
    out = subprocess.run([tool, "-target", f"127.0.0.1:{port}", "-proto", proto, "-kind", kind, "-c", str(c),
                          "-d", dur, "-names", names, "-once", str(once)], check=True, capture_output=True, text=True)
    return json.loads(out.stdout)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binaries", nargs="+")
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--dur", default="1500ms")
    ap.add_argument("--lists", default="synthetic", choices=["synthetic", "real", "both"])
    ap.add_argument("--only", default="", help="comma list of proto-kind-clients")
    ap.add_argument("--json")
    a = ap.parse_args()
    bins = [b.split("=", 1) for b in a.binaries]
    only = set(filter(None, a.only.split(",")))
    base = pathlib.Path(tempfile.mkdtemp(prefix="aghbench"))
    tool = base / "dnsload"
    subprocess.run(["go", "build", "-o", tool, "./rust/bench/dnsload"], cwd=ROOT, check=True)
    stub = subprocess.Popen([tool, "-stub", f"127.0.0.1:{STUB}"])
    data = {}
    try:
        for kind in ["synthetic", "real"] if a.lists == "both" else [a.lists]:
            ids, names = make_lists(kind, base / kind)
            name_file = base / f"{kind}.names"
            name_file.write_text("\n".join(names))
            for rnd in range(a.rounds):
                order = bins if rnd % 2 == 0 else bins[::-1]
                for label, binary in order:
                    put = lambda key, val: data.setdefault((kind, key), {}).setdefault(label, []).append(val)
                    s = Server(str(pathlib.Path(binary).resolve()), base / kind, ids, base)
                    time.sleep(2)
                    put("start s", s.start)
                    put("RSS idle MB", stat(s.proc.pid)[0])
                    r = load(tool, name_file, "udp", "block", 32, "0s", once=min(len(names), 100000))
                    if r["bad"]:
                        print(f"warning: {label} {kind}: {r['bad']} of {r['count'] + r['bad']} blocked names had no answer")
                    time.sleep(1)
                    put("RSS after 100k blocked MB", stat(s.proc.pid)[0])
                    s.stop()

                    s = Server(str(pathlib.Path(binary).resolve()), base / kind, ids, base)
                    time.sleep(1)
                    for proto, q, c in SCENARIOS:
                        if only and f"{proto}-{q}-{c}" not in only:
                            continue
                        cpu = stat(s.proc.pid)[1]
                        r = load(tool, name_file, proto, q, c, a.dur)
                        r["cpu_us"] = (stat(s.proc.pid)[1] - cpu) * 1e6 / max(1, r["count"])
                        put((proto, q, c), r)
                    put("RSS after load MB", stat(s.proc.pid)[0])
                    s.stop()
        print(f"load average: {open('/proc/loadavg').read().split()[:3]}, rounds: {a.rounds}, duration: {a.dur}\n")
        print("| Lists | Scenario | Binary | QPS | p50 µs | p99 µs | p99.9 µs | CPU µs/query | bad |\n|---|---|---|---:|---:|---:|---:|---:|---:|")
        med = lambda rs, k: statistics.median(r[k] for r in rs)
        for (kind, key), by in data.items():
            if isinstance(key, tuple):
                for label, rs in by.items():
                    print(f"| {kind} | {key[0]} {key[1]} c={key[2]} | {label} | {med(rs, 'qps'):,.0f} | {med(rs, 'p50_us'):.0f} | "
                          f"{med(rs, 'p99_us'):.0f} | {med(rs, 'p999_us'):.0f} | {med(rs, 'cpu_us'):.1f} | {sum(r['bad'] for r in rs)} |")
        print("\n| Lists | Metric | " + " | ".join(l for l, _ in bins) + " |\n|---|---|" + "---:|" * len(bins))
        for (kind, key), by in data.items():
            if isinstance(key, str):
                print(f"| {kind} | {key} | " + " | ".join(f"{statistics.median(by[l]):.2f}" for l, _ in bins) + " |")
        if a.json:
            json.dump([{"lists": k, "key": key, "runs": by} for (k, key), by in data.items()], open(a.json, "w"), indent=1)
    finally:
        stub.kill()
        shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    main()
