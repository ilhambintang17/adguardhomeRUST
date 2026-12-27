//! `internal/aghnet` against the Go oracle.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::type_complexity)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agh_base::Error;
use agh_base::netip::{Addr, AddrPort, Prefix};
use agh_json::Value;
use agh_net::hosts::HostsContainer;
use agh_net::iface::{IfAddr, NetIface, NetInterface, iface_dns_ip_addrs, iface_ip_addrs};
use agh_net::ignore::IgnoreEngine;
use agh_os::exec::{ExitCode, FakeCommand, FakeRunner};
use agh_os::log::Logger;
use agh_os::watcher::FsWatcher;
use common::{Oracle, b64, field, items, text, tmp};
use tokio::sync::mpsc;

fn strings(v: &Value) -> Vec<String> {
    items(v).iter().map(|s| text(s).to_owned()).collect()
}

fn boolean(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        _ => panic!("not a bool: {v:?}"),
    }
}

fn json(s: &str) -> String {
    String::from_utf8(agh_json::marshal(&s.to_owned()).unwrap()).unwrap()
}

struct Fake {
    addrs: Vec<IfAddr>,
    fail: bool,
    empty_reads: u32,
}

impl NetIface for Fake {
    fn addrs(&mut self) -> Result<Vec<IfAddr>, Error> {
        if self.fail {
            return Err(Error::msg("test error"));
        }
        if self.empty_reads > 0 {
            self.empty_reads -= 1;
            return Ok(Vec::new());
        }
        Ok(self.addrs.clone())
    }
}

fn ip_result(want: &Value, got: Result<Vec<Addr>, Error>, what: &str) {
    let (error, ips) = match got {
        Ok(ips) => (String::new(), ips.iter().map(ToString::to_string).collect()),
        Err(e) => (e.to_string(), Vec::new()),
    };
    assert_eq!(error, text(field(want, "error")), "{what}");
    assert_eq!(ips, strings(field(want, "ips")), "{what}");
}

#[tokio::test]
async fn local_cases_as_go() {
    let mut go = Oracle::start("net-local");
    let res = go.call(r#"{"op":"aghnet_local"}"#).unwrap();
    let logger = Logger::discard();

    let gateways = field(&res, "gateway");
    for (name, stdout, code, fail) in [
        ("success_v4", "default via 1.2.3.4 onlink", 0, false),
        ("success_v6", "default via ::ffff onlink", 0, false),
        ("bad_output", "non-default via 1.2.3.4 onlink", 0, false),
        ("err_runcmd", "", 0, true),
        ("bad_code", "", 1, false),
    ] {
        let runner = FakeRunner::new([FakeCommand {
            cmd: "ip route show dev ifaceName".into(),
            stdout: stdout.into(),
            code: code as ExitCode,
            err: fail.then(|| Error::msg("can't run command")),
        }]);
        let got = agh_net::gateway_ip(&logger, &runner, "ifaceName").await;
        // The text of the invalid address is the same as Go's.
        assert_eq!(got.to_string(), text(field(gateways, name)), "{name}");
    }

    let prefixes = [
        "192.168.0.1/0",
        "192.168.0.1/20",
        "102:304:506:708:90a:b0c:d0e:f10/128",
        "192.168.0.1/32",
        "0.0.0.0/0",
        "",
    ];
    let got: Vec<String> = prefixes
        .iter()
        .map(|p| {
            let p = Prefix::parse(p).unwrap_or_default();
            agh_net::broadcast_from_prefix(p).to_string()
        })
        .collect();
    assert_eq!(got, strings(field(&res, "broadcast")));

    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let ap = |a: std::net::SocketAddr| AddrPort::parse(a.to_string()).unwrap();
    let ports = field(&res, "check_port");
    let op = |r: Result<(), Error>| match r {
        Ok(()) => String::new(),
        Err(e) => {
            assert!(agh_net::is_addr_in_use(&e), "{e}");
            "listen".to_owned()
        }
    };
    let tcp_addr = ap(tcp.local_addr().unwrap());
    let udp_addr = ap(udp.local_addr().unwrap());
    assert_eq!(
        op(agh_net::check_port("tcp", &tcp_addr)),
        text(field(ports, "tcp_bound"))
    );
    assert_eq!(
        op(agh_net::check_port("udp", &udp_addr)),
        text(field(ports, "udp_bound"))
    );
    assert_eq!(
        op(agh_net::check_port("bad_network", &AddrPort::default())),
        text(field(ports, "bad_network"))
    );
    assert_eq!(
        op(agh_net::check_port(
            "udp",
            &AddrPort::parse("0.0.0.0:0").unwrap()
        )),
        text(field(ports, "can_bind"))
    );

    let in_use = field(&res, "is_addr_in_use");
    let taken = std::net::TcpListener::bind(tcp.local_addr().unwrap()).unwrap_err();
    assert_eq!(
        agh_net::is_addr_in_use(&Error::new(taken)),
        boolean(field(in_use, "addr_in_use"))
    );
    assert_eq!(
        agh_net::is_addr_in_use(&Error::msg("not addr in use")),
        boolean(field(in_use, "another"))
    );

    let comments: Vec<bool> = ["", "# comment", "1.2.3.4"]
        .iter()
        .map(|s| agh_net::is_comment_or_empty(s))
        .collect();
    let want: Vec<bool> = items(field(&res, "is_comment_or_empty"))
        .iter()
        .map(boolean)
        .collect();
    assert_eq!(comments, want);

    let host = field(&res, "hostname");
    let got: Vec<String> = ["127.0.0.1", "fe00::1", "::ffff:1.2.3.4"]
        .iter()
        .map(|s| agh_net::generate_hostname(&Addr::parse(s).unwrap()).unwrap())
        .collect();
    assert_eq!(got, strings(field(host, "valid")));
    assert_eq!(
        agh_net::generate_hostname(&Addr::default()).is_none(),
        boolean(field(host, "invalid_panics"))
    );

    let ips = ["127.0.0.1", "192.168.0.1", "8.8.8.8"];
    let mutation = field(&res, "ip_mut");
    let apply = |m: &agh_net::IpMut| -> Vec<String> {
        ips.iter()
            .map(|s| {
                let mut a = Addr::parse(s).unwrap();
                (m.load())(&mut a);
                a.to_string()
            })
            .collect()
    };
    assert_eq!(
        apply(&agh_net::IpMut::new(None)),
        strings(field(mutation, "no_mutation"))
    );
    let zero: agh_net::IpMutFn = Arc::new(|a| *a = Addr::from_4([0; 4]));
    assert_eq!(
        apply(&agh_net::IpMut::new(Some(zero))),
        strings(field(mutation, "zero_mutation"))
    );

    let v4 = IfAddr::Net {
        ip: Addr::from_4([1, 2, 3, 4]),
        bits: 0,
    };
    let v6_bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6];
    let v6 = IfAddr::Net {
        ip: Addr::from_16(v6_bytes),
        bits: 0,
    };
    let fake = |addrs: &[IfAddr], fail, empty_reads| Fake {
        addrs: addrs.to_vec(),
        fail,
        empty_reads,
    };
    let want = field(&res, "iface_ip_addrs");
    for (name, mut iface, version) in [
        ("ipv4_success", fake(std::slice::from_ref(&v4), false, 0), 4),
        (
            "ipv4_success_with_ipv6",
            fake(&[v6.clone(), v4.clone()], false, 0),
            4,
        ),
        ("ipv4_error", fake(&[], true, 0), 4),
        ("ipv6_success", fake(std::slice::from_ref(&v6), false, 0), 6),
        (
            "ipv6_success_with_ipv4",
            fake(&[v6.clone(), v4.clone()], false, 0),
            6,
        ),
        ("ipv6_error", fake(&[], true, 0), 6),
        ("bad_proto", fake(&[], false, 0), 10),
        (
            "ipaddr_v4",
            fake(&[IfAddr::Ip(Addr::from_4([1, 2, 3, 4]))], false, 0),
            4,
        ),
        (
            "ipaddr_v6",
            fake(&[IfAddr::Ip(Addr::from_16(v6_bytes))], false, 0),
            6,
        ),
        ("non_ipv4", fake(&[IfAddr::Other], false, 0), 4),
    ] {
        ip_result(field(want, name), iface_ip_addrs(&mut iface, version), name);
    }
    let want = field(&res, "iface_dns_ip_addrs");
    for (name, mut iface, version) in [
        ("ipv4_success", fake(std::slice::from_ref(&v4), false, 0), 4),
        (
            "ipv4_success_with_ipv6",
            fake(&[v6.clone(), v4.clone()], false, 0),
            4,
        ),
        ("ipv4_error", fake(&[], true, 0), 4),
        ("ipv4_wait", fake(std::slice::from_ref(&v4), false, 1), 4),
        ("ipv6_success", fake(std::slice::from_ref(&v6), false, 0), 6),
        (
            "ipv6_success_with_ipv4",
            fake(&[v6.clone(), v4.clone()], false, 0),
            6,
        ),
        ("ipv6_error", fake(&[], true, 0), 6),
        ("ipv6_wait", fake(std::slice::from_ref(&v6), false, 1), 6),
        ("empty", fake(&[], false, 0), 4),
        ("many", fake(&[v4.clone(), v4.clone()], false, 0), 4),
    ] {
        let got = iface_dns_ip_addrs(&logger, &mut iface, version, 2, Duration::ZERO).await;
        ip_result(field(want, name), got, name);
    }

    let iface = NetInterface {
        addresses: vec![
            Addr::parse("1.2.3.4").unwrap(),
            Addr::parse("aaaa::1").unwrap(),
        ],
        subnets: Vec::new(),
        name: "iface0".into(),
        hardware_addr: vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        flags: 1 | 16,
        mtu: 1500,
    };
    assert_eq!(
        format!("{}\n", String::from_utf8(iface.to_json()).unwrap()),
        text(field(&res, "net_interface_json"))
    );
}

/// A watcher which only remembers what was added.
struct Watcher {
    events: Mutex<Option<mpsc::Receiver<()>>>,
    added: Mutex<Vec<PathBuf>>,
    fail: bool,
}

impl Watcher {
    fn new(fail: bool) -> (Arc<Self>, mpsc::Sender<()>) {
        let (tx, rx) = mpsc::channel(1);
        let w = Arc::new(Self {
            events: Mutex::new(Some(rx)),
            added: Mutex::default(),
            fail,
        });
        (w, tx)
    }
}

impl FsWatcher for Watcher {
    fn events(&self) -> Option<mpsc::Receiver<()>> {
        self.events.lock().unwrap().take()
    }

    fn add(&self, path: &Path) -> Result<(), Error> {
        self.added.lock().unwrap().push(path.to_path_buf());
        if self.fail {
            return Err(Error::msg("error"));
        }
        Ok(())
    }

    fn remove(&self, _: &Path) -> Result<(), Error> {
        Ok(())
    }

    fn shutdown(&self) {}
}

fn write(root: &Path, files: &[(&str, &str)]) {
    for (name, data) in files {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }
}

/// The records as a sorted list of lines.
fn records(c: &HostsContainer) -> Vec<String> {
    let storage = c.storage();
    let mut out = Vec::new();
    storage.range_names(|addr, names| {
        out.push(format!("addr {addr} {}", names.join(" ")));
        true
    });
    storage.range_addrs(|name, addrs| {
        let addrs: Vec<String> = addrs.iter().map(ToString::to_string).collect();
        out.push(format!("name {name} {}", addrs.join(" ")));
        true
    });
    out.sort();
    out
}

fn go_records(snapshot: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for (kind, key) in [("addr", "by_addr"), ("name", "by_name")] {
        let Value::Object(m) = field(snapshot, key) else {
            panic!("{snapshot:?}")
        };
        for (k, v) in m {
            out.push(format!("{kind} {k} {}", strings(v).join(" ")));
        }
    }
    out.sort();
    out
}

fn check_container(root: &Path, want: &Value, paths: &[&str], fail: bool, what: &str) {
    let (watcher, _tx) = Watcher::new(fail);
    let got = HostsContainer::new(Logger::discard(), root, watcher.clone(), paths);
    let error = got
        .as_ref()
        .err()
        .map(ToString::to_string)
        .unwrap_or_default();
    assert_eq!(error, text(field(want, "error")), "{what}");
    if let Ok(c) = &got {
        assert_eq!(records(c), go_records(field(want, "snapshot")), "{what}");
    }
    let added: Vec<String> = watcher
        .added
        .lock()
        .unwrap()
        .iter()
        .map(|p| p.strip_prefix(root).unwrap().display().to_string())
        .collect();
    let want = match field(want, "watched") {
        Value::Null => Vec::new(),
        // Go adds the paths under its root, "/".
        v => strings(v)
            .iter()
            .map(|p| p.trim_start_matches('/').to_owned())
            .collect(),
    };
    assert_eq!(added, want, "{what}");
}

#[tokio::test]
async fn hosts_container_as_go() {
    let mut go = Oracle::start("net-hosts");
    let res = go.call(r#"{"op":"hosts_local"}"#).unwrap();

    let base = tmp("hosts-base");
    write(&base, &[("dir/file1", "127.0.0.1 localhost\n")]);
    let new = field(&res, "new_container");
    for (name, paths, fail) in [
        ("one_file", &["dir/file1"][..], false),
        ("no_files", &[], false),
        ("non_existent_file", &["dir/file2"], false),
        ("whole_dir", &["dir"], false),
        ("partly_missing", &["dir/file2", "dir/file1"], false),
        ("err_watcher", &["dir/file1"], true),
    ] {
        check_container(&base, field(new, name), paths, fail, name);
    }

    let root = tmp("hosts-paths");
    write(
        &root,
        &[
            ("dir_0/file_1", "127.0.0.1 file1.test\n"),
            ("dir_0/file_2", "192.0.2.2 file2.test\n"),
            ("dir_0/dir_1/file_3", "198.51.100.3 file3.test\n"),
        ],
    );
    let patterns = field(&res, "path_patterns");
    for (name, paths) in [
        ("no_paths", &[][..]),
        ("single_file", &["dir_0/file_1"]),
        ("several_files", &["dir_0/file_1", "dir_0/file_2"]),
        ("whole_dir", &["dir_0"]),
        ("file_and_dir", &["dir_0/file_1", "dir_0/dir_1"]),
        ("non_existing", &["dir_0/file_3"]),
    ] {
        check_container(&root, field(patterns, name), paths, false, name);
    }

    let order = tmp("hosts-order");
    write(
        &order,
        &[
            ("dir/b", "192.0.2.5 zulu.test\n192.0.2.9 bravo.test\n"),
            (
                "dir/a",
                "192.0.2.9 Zulu.test alpha.test\n2001:db8::2 zulu.test\n192.0.2.1 zulu.test ALPHA.test\n192.0.2.9 mike.test ZULU.test\n",
            ),
        ],
    );
    check_container(
        &order,
        field(&res, "order"),
        &["dir/b", "dir/a", "dir"],
        false,
        "order",
    );

    let refresh = tmp("hosts-refresh");
    write(&refresh, &[("dir/file1", "127.0.0.1 hostname\n")]);
    let (watcher, events) = Watcher::new(false);
    let c = HostsContainer::new(Logger::discard(), &refresh, watcher, &["dir"]).unwrap();
    let mut updates = c.updates();
    let want = items(field(&res, "refresh"));
    updates.mark_changed();
    for (i, change) in [
        None,
        Some(("dir/file2", "1.2.3.4 alias\n")),
        Some(("dir/file1", "127.0.0.1 alias\n")),
        Some(("dir/file2", "127.0.0.1 hostname\n")),
    ]
    .into_iter()
    .enumerate()
    {
        if let Some(file) = change {
            write(&refresh, &[file]);
            events.send(()).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(1), updates.changed())
            .await
            .unwrap()
            .unwrap();
        updates.borrow_and_update();
        assert_eq!(records(&c), go_records(&want[i]), "refresh {i}");
    }
    c.close();
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n.max(1) as u64) as usize
    }

    fn word(&mut self, parts: &[&str], max: usize) -> String {
        (0..self.below(max + 1))
            .map(|_| parts[self.below(parts.len())])
            .collect()
    }
}

fn seconds() -> Option<u64> {
    std::env::var("AGH_FUZZ_SECONDS")
        .ok()
        .and_then(|s| s.parse().ok())
}

/// The parsers of addresses, subnets, ciphers and ignore rules on generated
/// text.
#[test]
fn text_parsers_as_go() {
    let mut go = Oracle::start("net-text");
    let parts = [
        "1", "2", "255", "256", "0", ".", ":", "::", "/", "[", "]", "%", "eth0", "udp://",
        "tls://", "https://", "a", "f", "-", "host", "@", "?", "#", " ", "24", "129", "|", "^",
        "*", "$",
    ];
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let start = std::time::Instant::now();
    let mut count = 0_u64;
    loop {
        match seconds() {
            Some(s) if start.elapsed() >= Duration::from_secs(s) => break,
            None if count >= 1500 => break,
            _ => {}
        }
        let s = rng.word(&parts, 9);
        let want = go.call(&format!(
            r#"{{"op":"addr_port","body":{},"default_port":53}}"#,
            b64(s.as_bytes())
        ));
        let got = agh_net::parse_addr_port(&s, 53)
            .map(|a| a.to_string())
            .map_err(|e| e.to_string());
        assert_eq!(
            got.ok(),
            want.as_ref().ok().map(|v| text(v).to_owned()),
            "addr_port {s:?}"
        );
        if let Err(e) = want {
            let got = agh_net::parse_addr_port(&s, 53).unwrap_err().to_string();
            assert_eq!(got, e, "addr_port {s:?}");
        }

        let want = go.call(&format!(
            r#"{{"op":"subnet","body":{}}}"#,
            b64(s.as_bytes())
        ));
        let got = agh_net::parse_subnet(&s)
            .map(|a| a.to_string())
            .map_err(|e| e.to_string());
        assert_eq!(got, want.map(|v| text(&v).to_owned()), "subnet {s:?}");

        let rule = rng.word(&parts, 6);
        let hosts = ["a", "host", "a.host", "1.2", "eth0", ""];
        let host_list: Vec<String> = hosts.iter().map(|h| json(h)).collect();
        let want = go.call(&format!(
            r#"{{"op":"ignore","values":[{},{}],"enabled":true,"hosts":[{}]}}"#,
            json(&rule),
            json(&s),
            host_list.join(",")
        ));
        let got = IgnoreEngine::new(vec![rule.clone(), s.clone()], true)
            .map(|e| hosts.iter().map(|h| e.has(h)).collect::<Vec<_>>());
        assert_eq!(
            got.ok(),
            want.ok().map(|v| items(&v).iter().map(boolean).collect()),
            "ignore {rule:?} {s:?}"
        );
        count += 1;
    }
    println!("{count} cases");

    for names in [
        &[
            "TLS_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        ][..],
        &["TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
        &["TLS_AES_128_GCM_SHA256", "bad \"name\""],
        &[],
    ] {
        let list: Vec<String> = names.iter().map(|h| json(h)).collect();
        let want = go
            .call(&format!(
                r#"{{"op":"ciphers","values":[{}]}}"#,
                list.join(",")
            ))
            .map(|v| {
                format!(
                    "{:?}",
                    items(&v)
                        .iter()
                        .map(|n| String::from_utf8(agh_json::marshal(n).unwrap()).unwrap())
                        .collect::<Vec<_>>()
                )
            });
        let got = agh_net::tls::parse_ciphers(names)
            .map(|v| {
                format!(
                    "{:?}",
                    v.iter().map(ToString::to_string).collect::<Vec<_>>()
                )
            })
            .map_err(|e| e.to_string());
        assert_eq!(got, want);
    }
}

/// The cases of Go's `TestHasStaticIP`.  Only temporary directories are used.
#[test]
fn has_static_ip_cases() {
    const DHCPCD: &str = "etc/dhcpcd.conf";
    const NET: &str = "etc/network/interfaces";
    let none = Err("no information about static ip".to_owned());
    let dhcpcd = |line: &str| {
        format!(
            "#comment\n# comment\n{line}\nstatic ip_address=192.168.0.1/24\n# interface wlan0\nstatic ip_address=192.168.1.1/24\n# comment\n"
        )
    };
    let cases: [(&[(&str, String)], Result<bool, String>); 6] = [
        (&[(DHCPCD, dhcpcd("interface eth0"))], none.clone()),
        (&[(DHCPCD, dhcpcd("interface wlan0"))], Ok(true)),
        (
            &[(NET, "allow-hotplug wlan0\n#iface enp0s3 inet static\niface wlan0 inet dhcp\n".into())],
            none,
        ),
        (
            &[(NET, "allow-hotplug wlan0\niface wlan0 inet static\n  address 192.168.0.200\n#iface wlan0 inet dhcp\n".into())],
            Ok(true),
        ),
        (
            &[
                (NET, "source hello\n#iface wlan0 inet static\n".into()),
                ("hello", "iface wlan0 inet static\n".into()),
            ],
            Ok(true),
        ),
        (&[(NET, "source hello\niface wlan0 inet static\n".into())], Ok(true)),
    ];
    for (i, (files, want)) in cases.into_iter().enumerate() {
        let root = tmp(&format!("static-ip-{i}"));
        let files: Vec<(&str, &str)> = files.iter().map(|(n, d)| (*n, d.as_str())).collect();
        write(&root, &files);
        let got = agh_net::staticip::has_static_ip(&root, "wlan0").map_err(|e| e.to_string());
        assert_eq!(got, want, "case {i}");
    }
}

#[test]
fn has_static_dhcpcd_address_before_a_too_long_line() {
    let root = tmp("static-ip-long-after-match");
    let mut body = String::from("interface wlan0\nstatic ip_address=192.0.2.10/24\n");
    body.push_str(&"x".repeat(64 * 1024));
    body.push('\n');
    write(&root, &[("etc/dhcpcd.conf", &body)]);

    assert_eq!(
        agh_net::staticip::has_static_ip(&root, "wlan0").map_err(|e| e.to_string()),
        Ok(true)
    );
}

#[test]
fn set_static_ip_changes_only_a_temporary_dhcpcd_file() {
    let root = tmp("set-static-ip-file");
    write(&root, &[("etc/dhcpcd.conf", "# existing config\n")]);
    let subnet = Prefix::parse("192.0.2.20/24").unwrap();
    let gateway = Addr::parse("192.0.2.1").unwrap();

    agh_net::staticip::set_static_ip(&root, "test0", &subnet, &gateway).unwrap();

    let contents = std::fs::read_to_string(root.join("etc/dhcpcd.conf")).unwrap();
    assert!(contents.starts_with("# existing config\n"));
    assert!(contents.contains("interface test0\nstatic ip_address=192.0.2.20/24\n"));
    assert!(contents.contains("static routers=192.0.2.1\n"));
}

/// Generated hosts files give the records of Go.  Run longer with
/// `AGH_FUZZ_SECONDS`.
#[tokio::test]
async fn hosts_files_as_go() {
    let mut go = Oracle::start("net-hosts-fuzz");
    let root = tmp("hosts-fuzz");
    let parts = [
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "192.0.2.1",
        "fe80::1%eth0",
        "::ffff:1.2.3.4",
        "1.2.3",
        " ",
        " ",
        "\t",
        "\n",
        "\n",
        "\r\n",
        "\r",
        "#",
        "host",
        "Host.Example.",
        "a-b",
        "-a",
        "_x",
        ".",
        "..",
        "localhost",
        "xn--e1afmkfd",
        "é",
        "\u{a0}",
        "\u{b}",
        "\u{c}",
        "%",
        "*",
        "a123456789012345678901234567890123456789012345678901234567890123",
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let start = std::time::Instant::now();
    let mut count = 0_u64;
    loop {
        match seconds() {
            Some(s) if start.elapsed() >= Duration::from_secs(s) => break,
            None if count >= 500 => break,
            _ => {}
        }
        let mut data = rng.word(&parts, 40).into_bytes();
        if !data.is_empty() && rng.below(4) == 0 {
            let i = rng.below(data.len());
            data[i] = rng.below(256) as u8;
        }
        std::fs::write(root.join("hosts"), &data).unwrap();
        let want = go
            .call(&format!(r#"{{"op":"hosts_file","body":{}}}"#, b64(&data)))
            .unwrap();
        let (watcher, _tx) = Watcher::new(false);
        let got = HostsContainer::new(Logger::discard(), &root, watcher, &["hosts"]);
        let error = got
            .as_ref()
            .err()
            .map(ToString::to_string)
            .unwrap_or_default();
        let shown = String::from_utf8_lossy(&data);
        assert_eq!(error, text(field(&want, "error")), "{shown:?}");
        if let Ok(c) = &got {
            assert_eq!(
                records(c),
                go_records(field(&want, "snapshot")),
                "{shown:?}"
            );
        }
        count += 1;
    }
    println!("{count} cases");
}
