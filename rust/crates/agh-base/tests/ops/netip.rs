use agh_base::Error;
use agh_base::netip::{Addr, AddrPort, Prefix};

use super::{arg, int, join, outcome};
use crate::common::{Op, Rng};

pub const ADDRS: &[&str] = &[
    "1.2.3.4",
    "0.0.0.0",
    "255.255.255.255",
    "127.0.0.1",
    "10.0.0.1",
    "172.16.5.4",
    "192.168.1.1",
    "169.254.1.1",
    "224.0.0.1",
    "224.0.1.1",
    "240.0.0.1",
    "100.64.0.1",
    "192.0.2.5",
    "198.18.0.1",
    "198.51.100.7",
    "203.0.113.9",
    "192.88.99.1",
    "192.0.0.3",
    "::",
    "::1",
    "fe80::1",
    "fe80::1%eth0",
    "fe80::1%a-very-long-interface-name",
    "::ffff:1.2.3.4",
    "::ffff:127.0.0.1%lo",
    "2001:db8::1",
    "2001:db8:1:2:3:4:5:6",
    "1:0:0:2:0:0:0:3",
    "0:0:1::",
    "fd00::1",
    "fc00::1",
    "ff01::1",
    "ff02::1",
    "ff05::1:3",
    "64:ff9b::1.2.3.4",
    "64:ff9b:1::1",
    "100::1",
    "2002::1",
    "2001::1",
    "2620:4f:8000::1",
    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "::fffe:1.2.3.4",
    "1:2:3:4:5:6:7::",
    "::2:3:4:5:6:7:8",
    "1:2:3:4:5:6:1.2.3.4",
    "2620:4f:8000::",
    "FD9E:1A04:F01D::1",
];
const TOKENS: &[&str] = &[
    ".", ":", "::", "0", "1", "00", "255", "256", "f", "ffff", "10000", "%", "%eth0", "[", "]",
    "/", "/24", "-", "+", "g", "1.2.3.4", ":0:0", ":53",
];

pub fn random_text(rng: &mut Rng) -> Vec<u8> {
    rng.mutate(ADDRS, TOKENS)
}

/// A valid address, often close to the network of another.
pub fn random_addr(rng: &mut Rng) -> Addr {
    let base = Addr::parse(rng.pick(ADDRS)).unwrap();
    match rng.below(6) {
        0 => Addr::from_4((rng.u64() as u32).to_be_bytes()),
        1 => {
            // Runs of zero groups in all places.
            let groups: [u16; 8] = std::array::from_fn(|_| {
                if rng.chance(2) {
                    0
                } else {
                    rng.number() as u16
                }
            });

            Addr::from(std::net::Ipv6Addr::from(groups))
        }
        2 => {
            let mut b = base.octets().to_vec();
            let i = rng.below(b.len());
            b[i] ^= 1 << rng.below(8);

            Addr::from_slice(&b).unwrap().with_zone(base.zone())
        }
        3 => base.next(),
        4 => {
            base.with_zone(rng.pick(&["", "a", "b", "eth0", "0123456789abcde", "0123456789abcdef"]))
        }
        _ => base,
    }
}

pub fn random_valid(rng: &mut Rng) -> Addr {
    std::iter::repeat_with(|| random_addr(rng))
        .find(|a| a.is_valid())
        .unwrap()
}

pub fn random_prefix(rng: &mut Rng) -> Prefix {
    let a = random_valid(rng);
    let bits = rng.below(a.bit_len() as usize + 1) as i32;

    Prefix::from_addr(a, bits)
}

pub fn addr(a: &[u8]) -> Addr {
    Addr::parse(a).unwrap()
}

fn prefix(a: &[u8]) -> Prefix {
    Prefix::parse(a).unwrap()
}

fn ordering(o: std::cmp::Ordering) -> i32 {
    o as i32
}

/// Like the function of the same name in the oracle.
fn describe(ip: Addr) -> Vec<u8> {
    let nums = |b: &[u8]| agh_base::quote::join_slice(b).into_bytes();
    let flag = |b: bool| b.to_string().into_bytes();

    [
        ip.to_bytes().to_vec(),
        ip.to_string_expanded().to_vec(),
        ip.to_text().to_vec(),
        flag(ip.is_valid()),
        flag(ip.is_4()),
        flag(ip.is_6()),
        flag(ip.is_4_in_6()),
        flag(ip.is_link_local_unicast()),
        flag(ip.is_loopback()),
        flag(ip.is_multicast()),
        flag(ip.is_interface_local_multicast()),
        flag(ip.is_link_local_multicast()),
        flag(ip.is_global_unicast()),
        flag(ip.is_private()),
        flag(ip.is_unspecified()),
        arg(ip.bit_len()),
        ip.zone().to_vec(),
        ip.unmap().to_bytes().to_vec(),
        ip.next().to_bytes().to_vec(),
        ip.prev().to_bytes().to_vec(),
        ip.with_zone("").to_bytes().to_vec(),
        ip.with_zone("a long name of a zone").to_bytes().to_vec(),
        nums(&ip.octets()),
        nums(&ip.as_16()),
    ]
    .join(&b'|')
}

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "addr",
            run: |a| {
                let res = Addr::parse(&a[0]);
                assert_eq!(res.as_ref().ok().cloned(), Addr::try_parse(&a[0]));

                outcome(res, describe)
            },
            random: |r| {
                vec![if r.chance(3) {
                    random_valid(r).to_bytes().to_vec()
                } else {
                    random_text(r)
                }]
            },
        },
        Op {
            name: "addr_text",
            run: |a| {
                outcome(Addr::from_text(&a[0]), |a| {
                    let mut text = vec![];
                    a.append_to(&mut text);

                    text
                })
            },
            random: |r| vec![random_text(r)],
        },
        Op {
            name: "addr_cmp",
            run: |a| {
                let (x, y) = (addr(&a[0]), addr(&a[1]));

                Ok(join!(ordering(x.cmp(&y)), x == y))
            },
            random: |r| {
                vec![
                    random_valid(r).to_bytes().to_vec(),
                    random_valid(r).to_bytes().to_vec(),
                ]
            },
        },
        Op {
            name: "addr_prefix",
            run: |a| {
                let (ip, bits) = (addr(&a[0]), int(&a[1]) as i32);
                let from = Prefix::from_addr(ip.clone(), bits);

                outcome(ip.prefix(bits), |p| {
                    join!(p, from, from.bits(), from.to_text())
                })
            },
            random: |r| {
                vec![
                    random_valid(r).to_bytes().to_vec(),
                    arg(r.below(135) as i32 - 2),
                ]
            },
        },
        Op {
            name: "addr_port",
            run: |a| {
                outcome(AddrPort::parse(&a[0]), |ap| {
                    [
                        ap.to_bytes().to_vec(),
                        ap.addr().to_bytes().to_vec(),
                        arg(ap.port()),
                        ap.to_text().to_vec(),
                    ]
                    .join(&b'|')
                })
            },
            random: |r| match r.below(3) {
                0 => vec![
                    AddrPort::new(random_valid(r), r.number() as u16)
                        .to_bytes()
                        .to_vec(),
                ],
                1 => vec![random_text(r)],
                _ => vec![r.mutate(
                    &[
                        "1.2.3.4:53",
                        "[::1]:53",
                        "[fe80::1%eth0]:0",
                        "1.2.3.4:65536",
                        "[::ffff:1.2.3.4]:00080",
                    ],
                    TOKENS,
                )],
            },
        },
        Op {
            name: "addr_port_cmp",
            run: |a| {
                let (x, y) = (
                    AddrPort::parse(&a[0]).unwrap(),
                    AddrPort::parse(&a[1]).unwrap(),
                );

                Ok(join!(ordering(x.cmp(&y)), x == y))
            },
            random: |r| {
                let x = random_valid(r);
                let y = if r.chance(2) {
                    x.clone()
                } else {
                    random_valid(r)
                };

                vec![
                    AddrPort::new(x, r.below(3) as u16).to_bytes().to_vec(),
                    AddrPort::new(y, r.below(3) as u16).to_bytes().to_vec(),
                ]
            },
        },
        Op {
            name: "prefix",
            run: |a| {
                outcome(Prefix::parse(&a[0]), |p| {
                    join!(
                        p,
                        p.addr(),
                        p.bits(),
                        p.masked(),
                        p.is_single_ip(),
                        p.to_text()
                    )
                })
            },
            random: |r| match r.below(3) {
                0 => vec![arg(random_prefix(r))],
                1 => vec![random_text(r)],
                _ => vec![r.mutate(
                    &[
                        "1.2.3.0/24",
                        "::/0",
                        "2001:db8::/32",
                        "1.2.3.4/33",
                        "::1/129",
                        "0.0.0.0/0",
                        "1.2.3.4/",
                        "::1%a/3",
                    ],
                    TOKENS,
                )],
            },
        },
        Op {
            name: "prefix_ops",
            run: |a| {
                let (p, q, ip) = (prefix(&a[0]), prefix(&a[1]), addr(&a[2]));

                Ok::<_, Error>(join!(
                    ordering(p.cmp(&q)),
                    p == q,
                    p.overlaps(q),
                    p.contains(ip.clone()),
                    q.contains(ip),
                ))
                .map_err(|e| e.to_string().into_bytes())
            },
            random: |r| {
                let p = random_prefix(r);
                let q = match r.below(3) {
                    0 => p.masked(),
                    1 => Prefix::from_addr(p.addr(), r.below(33) as i32),
                    _ => random_prefix(r),
                };
                let ip = if r.chance(2) {
                    p.addr().next()
                } else {
                    random_valid(r)
                };
                let ip = if ip.is_valid() { ip } else { p.addr() };

                vec![arg(p), arg(q), ip.to_bytes().to_vec()]
            },
        },
    ]
}
