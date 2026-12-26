use agh_base::Error;
use agh_base::idna::{self, Converted};
use agh_base::netip::Addr;
use agh_base::netutil::{self, AddrFamily, HostPort, Mac};

use super::netip::{addr, random_text, random_valid};
use super::{arg, int, join, outcome};
use crate::common::{Args, Op, Outcome, Rng};

pub const NAMES: &[&str] = &[
    "example.org",
    "example.org.",
    "a.b.c.d.example.com",
    "bücher.example",
    "xn--bcher-kva.example",
    "пример.рф",
    "xn--e1afmkfd.xn--p1ai",
    "☃.net",
    "xn--n3h.net",
    "xn--",
    "xn--a",
    "xn--a-",
    "xn--99zzzzzzzzz",
    "xn--xn---epa",
    "",
    ".",
    "..",
    "a..b",
    "-a.b-",
    "_tcp._dns.example",
    "1.2.3.4",
    "localhost",
    "example.123",
    "\u{301}a.b",
    "ab\u{301}.c",
    "xn--zca",
    "日本語.jp",
    "xn--wgv71a119e.jp",
    "EXAMPLE.Org",
    "xn--1ch",
    "xn--lsa",
    "ẞ.ẞ",
    "a_b.c",
    "a b.c",
    "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijk.org",
    "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijkl.org",
];
pub const NAME_TOKENS: &[&str] = &[
    ".",
    "-",
    "_",
    "xn--",
    "a",
    "Z",
    "0",
    "9",
    "é",
    "ß",
    "\u{301}",
    "😀",
    "abcdefghijklmnopqrstuvwxyz",
    ".org",
    " ",
    "\0",
    "0123456789012345678901234567890123456789",
    "kva",
    "\u{fffd}",
];

fn random_name(rng: &mut Rng) -> Vec<u8> {
    let mut s = rng.mutate(NAMES, NAME_TOKENS);
    if rng.chance(40) {
        s = s.repeat(1 + rng.below(40));
    }

    s
}

fn converted((text, err): Converted<'_>) -> Outcome {
    let mut out = text.into_owned();
    out.push(b'|');
    out.extend(
        err.map_or("<nil>".to_owned(), |e| e.to_string())
            .into_bytes(),
    );

    Ok(out)
}

fn error<T>(res: Result<T, Error>) -> String {
    res.map_or_else(|e| e.to_string(), |_| "<nil>".to_owned())
}

const PORTS: &[&str] = &[
    "example.org:80",
    "[::1]:53",
    "1.2.3.4:53",
    "[fe80::1%eth0]:853",
    "::1",
    "[::1]",
    "[::1",
    "::1]:53",
    "a:b:c",
    "host",
    ":80",
    "a:",
    "",
    "host:65536",
    "host:-1",
    "[a]b:1",
    "[a]:1:2",
    "a]:1",
    "a[:1",
    "[[a]]:1",
    "[a:1]",
    "host:http",
    "host:000000000000000080",
    "[1.2.3.4]:53",
];
const PORT_TOKENS: &[&str] = &[
    ":", "[", "]", "[]", "%", "0", "65535", "a", "é", ".", " ", "::",
];

/// Text that is UTF-8, for functions that take `&str`.
fn utf8(s: Vec<u8>) -> Vec<u8> {
    String::from_utf8_lossy(&s).into_owned().into_bytes()
}

fn random_port_text(rng: &mut Rng) -> Args {
    vec![utf8(rng.mutate(PORTS, PORT_TOKENS))]
}

fn str(a: &[u8]) -> &str {
    std::str::from_utf8(a).unwrap()
}

const ARPA: &[&str] = &[
    "4.3.2.1.in-addr.arpa",
    "in-addr.arpa",
    "IN-ADDR.arpa.",
    "10.in-addr.arpa",
    "a.b.3.2.1.in-addr.arpa",
    "ip6.arpa",
    "01.in-addr.arpa",
    "256.in-addr.arpa",
    "5.4.3.2.1.in-addr.arpa",
    "1.0.z.127.in-addr.arpa",
    "a.ip6.arpa",
    "x.b.a.ip6.arpa",
    "aip6.arpa",
    "xin-addr.arpa",
    "valid.domain.example",
    "ab.ip6.arpa",
    "f.e.d.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.4.3.2.1.ip6.arpa",
    "F.E.D.C.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.4.3.2.1.Ip6.Arpa.",
    "5.f.e.d.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.4.3.2.1.ip6.arpa",
    "0.0.0.0.0.0.0.0.4.3.2.1.ip6.arpa",
    "\u{212a}.ip6.arpa",
];
const ARPA_TOKENS: &[&str] = &[
    ".",
    "0",
    "1",
    "f",
    "z",
    "00",
    "255",
    "256",
    "1.2.",
    "a.b.",
    ".in-addr.arpa",
    ".ip6.arpa",
    "0.0.0.0.0.0.0.0.",
    "-",
    "\u{212a}",
    "+",
];

const MACS: &[&str] = &[
    "00:00:5e:00:53:01",
    "02:00:5e:10:00:00:00:01",
    "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01",
    "00-00-5E-00-53-01",
    "02-00-5e-10-00-00-00-01",
    "00-00-00-00-fe-80-00-00-00-00-00-00-02-00-5e-10-00-00-00-01",
    "0000.5e00.5301",
    "0200.5e10.0000.0001",
    "0000.0000.fe80.0000.0000.0000.0200.5e10.0000.0001",
    "00005e005301",
    "02005e1000000001",
    "00000000fe8000000000000002005e1000000001",
    "",
    "00.00.00.00.fe.80.00.00.00.00.00.00.02.00.5e.10.00.00.00.01",
    "00:00:5e:00:53:0g",
    "00:00:5e:00:53-01",
    "00:00:5e:00:53:01:",
    "0000.5e00.5301.",
];
const MAC_TOKENS: &[&str] = &[":", "-", ".", "0", "aa", ":bb", ".cccc", "-FF", "g", "é"];

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "to_ascii",
            run: |a| converted(idna::to_ascii(&a[0])),
            random: |r| vec![random_name(r)],
        },
        Op {
            name: "to_unicode",
            run: |a| converted(idna::to_unicode(&a[0])),
            random: |r| vec![random_name(r)],
        },
        Op {
            name: "net_split_host_port",
            run: |a| {
                outcome(netutil::split_host_port_text(str(&a[0])), |(h, p)| {
                    join!(h, p, netutil::join_host_port_text(h, p))
                })
            },
            random: random_port_text,
        },
        Op {
            name: "split_host_port",
            run: |a| {
                outcome(netutil::split_host_port(str(&a[0])), |(h, p)| {
                    join!(h, p, netutil::join_host_port(h, p))
                })
            },
            random: random_port_text,
        },
        Op {
            name: "split_host",
            run: |a| {
                outcome(netutil::split_host(str(&a[0])), |h| {
                    join!(h, netutil::join_host_port(h, 1))
                })
            },
            random: random_port_text,
        },
        Op {
            name: "host_port",
            run: |a| {
                outcome(HostPort::parse(str(&a[0])), |hp| {
                    join!(hp, hp.host, hp.port)
                })
            },
            random: random_port_text,
        },
        Op {
            name: "name",
            run: |a| {
                let s = &a[0];

                Ok(join!(
                    error(netutil::validate_domain_name(s)),
                    error(netutil::validate_hostname(s)),
                    netutil::is_valid_hostname(s),
                    error(netutil::validate_hostname_label(s)),
                    netutil::is_valid_hostname_label(s),
                ))
            },
            random: |r| vec![random_name(r)],
        },
        Op {
            name: "subdomains",
            run: |a| {
                let (domain, top) = (str(&a[0]), str(&a[1]));

                Ok(join!(
                    netutil::is_subdomain(domain, top),
                    netutil::is_immediate_subdomain(domain, top),
                    netutil::subdomains(domain).collect::<Vec<_>>().join(","),
                ))
            },
            random: |r| {
                let mut domain = utf8(random_name(r));
                let top = utf8(random_name(r));
                if r.chance(2) {
                    domain.extend_from_slice(&top);
                }

                vec![domain, top]
            },
        },
        Op {
            name: "ip_text",
            run: |a| {
                let s = &a[0];

                Ok(join!(
                    netutil::parse_net_ip(s).map_or("<nil>".to_owned(), |a| a.to_string()),
                    error(netutil::parse_ip(s)),
                    netutil::parse_ipv4(s).map_or_else(|e| e.to_string(), |a| a.to_string()),
                    netutil::is_valid_ip_string(s),
                    netutil::is_valid_ip_port_string(s),
                    netutil::is_valid_ip_prefix_string(s),
                ))
            },
            random: |r| {
                let mut s = random_text(r);
                match r.below(4) {
                    0 => s.extend(format!("/{}", r.below(140)).bytes()),
                    1 => s.extend(format!(":{}", r.number()).bytes()),
                    2 => {
                        s.insert(0, b'[');
                        s.extend(format!("]:{}", r.below(70_000)).bytes());
                    }
                    _ => {}
                }

                vec![s]
            },
        },
        Op {
            name: "netutil_prefix",
            run: |a| outcome(netutil::Prefix::from_text(&a[0]), |p| join!(p)),
            random: |r| {
                let mut s = random_text(r);
                if r.chance(2) {
                    s.extend(format!("/{}", r.below(140)).bytes());
                }

                vec![s]
            },
        },
        Op {
            name: "ip_to_addr",
            run: |a| {
                let ip = &a[0];
                let show = |res: Result<_, Error>| {
                    res.map_or_else(|e| e.to_string(), |a: agh_base::netip::Addr| a.to_string())
                };

                Ok(join!(
                    show(netutil::ip_to_addr(ip, AddrFamily::V4)),
                    show(netutil::ip_to_addr(ip, AddrFamily::V6)),
                    show(netutil::ip_to_addr_no_mapped(ip)),
                    netutil::ip_bytes_text(ip),
                ))
            },
            random: |r| {
                let mut ip = random_valid(r).octets().to_vec();
                if r.chance(4) {
                    ip.truncate(r.below(16));
                }

                vec![ip]
            },
        },
        Op {
            name: "reversed",
            run: |a| {
                let s = &a[0];
                let show = |res: Result<agh_base::netip::Prefix, Error>| {
                    res.map_or_else(|e| e.to_string(), |p| p.to_string())
                };

                Ok(join!(
                    netutil::ip_from_reversed_addr(s)
                        .map_or_else(|e| e.to_string(), |a| a.to_string()),
                    show(netutil::prefix_from_reversed_addr(s)),
                    show(netutil::extract_reversed_addr(s)),
                ))
            },
            random: |r| {
                if r.chance(3) {
                    return vec![r.mutate(ARPA, ARPA_TOKENS)];
                }

                // A good name that is cut or has more labels.
                let name = netutil::ip_to_reversed_addr(random_valid(r)).unwrap();
                let labels: Vec<_> = name.split('.').collect();
                let mut name = labels[r.below(labels.len())..].join(".");
                if r.chance(3) {
                    let label =
                        r.pick(&["a", "b.c", "1", "0", "01", "zz", "example", "255", "256"]);
                    name = format!("{label}.{name}");
                }

                vec![name.into_bytes()]
            },
        },
        Op {
            name: "ip_to_reversed",
            run: |a| {
                outcome(
                    netutil::ip_to_reversed_addr(addr(&a[0])),
                    String::into_bytes,
                )
            },
            random: |r| vec![random_valid(r).without_zone().to_bytes().to_vec()],
        },
        Op {
            name: "networks",
            run: |a| {
                let ip = addr(&a[0]);

                Ok(join!(
                    netutil::is_locally_served(ip.clone()),
                    netutil::is_special_purpose(ip)
                ))
            },
            random: |r| vec![random_valid(r).to_bytes().to_vec()],
        },
        Op {
            name: "prefer",
            run: |a| {
                let parse = |s: &[u8]| Addr::from_text(s).unwrap();
                let (a, b) = (parse(&a[0]), parse(&a[1]));

                Ok(join!(
                    netutil::prefer_ipv4(&a, &b) as i32,
                    netutil::prefer_ipv6(&a, &b) as i32
                ))
            },
            random: |r| {
                let mut one = || {
                    if r.chance(4) {
                        vec![]
                    } else {
                        random_valid(r).to_bytes().to_vec()
                    }
                };

                vec![one(), one()]
            },
        },
        Op {
            name: "sort_prefer",
            run: |a| {
                let mut v4: Vec<_> = a.iter().map(|s| Addr::from_text(s).unwrap()).collect();
                let mut v6 = v4.clone();
                netutil::sort_prefer_ipv4(&mut v4);
                netutil::sort_prefer_ipv6(&mut v6);

                let show = |addrs: &[Addr]| {
                    let text: Vec<_> = addrs.iter().map(|a| a.to_bytes().to_vec()).collect();

                    [b"[".as_slice(), &text.join(&b' '), b"]"].concat()
                };

                Ok([show(&v4), show(&v6)].join(&b'|'))
            },
            // Long enough for more than the insertion sort of both sides.
            random: |r| {
                (0..r.below(64))
                    .map(|_| {
                        if r.chance(2) {
                            vec![]
                        } else {
                            random_valid(r).to_bytes().to_vec()
                        }
                    })
                    .collect()
            },
        },
        Op {
            name: "mac",
            run: |a| {
                let s = str(&a[0]);

                Ok(join!(
                    Mac::parse(s).map_or_else(|e| e.to_string(), |m| m.to_string()),
                    netutil::is_valid_mac_string(s.as_bytes()),
                ))
            },
            random: |r| vec![utf8(r.mutate(MACS, MAC_TOKENS))],
        },
        Op {
            name: "validate_mac",
            run: |a| {
                let res = netutil::validate_mac(&a[0]);
                assert_eq!(res.is_ok(), Mac::from_slice(&a[0]).is_ok());

                Ok(join!(netutil::format_mac(&a[0]), error(res)))
            },
            random: |r| vec![(0..r.below(24)).map(|_| r.u64() as u8).collect()],
        },
        Op {
            name: "addr_family",
            run: |a| Ok(join!(AddrFamily::from_rr_type(int(&a[0]) as u16))),
            random: |r| vec![arg(r.below(30))],
        },
    ]
}
