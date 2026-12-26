//! The functions that are compared, the same as in `rust/oracle/dnsmsg`.

mod generate;

use std::io::Write as _;
use std::net::IpAddr;

use agh_dnsmsg::*;

use crate::common::{Op, Outcome, Rng};

fn pack_line(out: &mut Vec<u8>, m: &Msg) {
    match m.pack() {
        Ok(b) => {
            out.extend_from_slice(b"\npack ");
            for b in b {
                let _ = write!(out, "{b:02x}");
            }
        }
        Err(e) => {
            let _ = write!(out, "\npack error {e}");
        }
    }
}

fn describe(out: &mut Vec<u8>, m: &mut Msg) {
    out.extend(m.to_bytes());
    let _ = write!(out, "\nrcode {}", m.rcode);
    for compress in [false, true] {
        m.compress = compress;
        let _ = write!(out, "\nlen {}", m.wire_len());
        pack_line(out, m);
    }
}

fn truncate(out: &mut Vec<u8>, m: &mut Msg, size: usize) {
    m.compress = false;
    m.truncate(size);
    let _ = write!(
        out,
        "\ntruncate {size}: {} {} {} {} {}",
        m.truncated,
        m.compress,
        m.answer.len(),
        m.ns.len(),
        m.extra.len()
    );
    pack_line(out, m);
}

fn num(b: &[u8]) -> usize {
    std::str::from_utf8(b).unwrap().parse().unwrap()
}

fn unpack(a: &[Vec<u8>]) -> Outcome {
    let mut m = Msg::default();
    let mut out = vec![];
    if let Err(e) = m.unpack_from(&a[0]) {
        let _ = writeln!(out, "error {e}");
    }
    describe(&mut out, &mut m);
    truncate(&mut out, &mut m, num(&a[1]));

    Ok(out)
}

fn build(a: &[Vec<u8>]) -> Outcome {
    let [qname, rname, s1, s2] = [&a[0], &a[1], &a[2], &a[3]].map(Vec::clone);
    let rr = |name: &Name, rtype, data| Record::new(name.clone(), rtype, 7, data);
    let bytes = |s: &Vec<u8>| Value::Bytes(s.clone());
    let mut opt = Record::opt(1232, false);
    opt.data = RData::Opt(vec![
        Edns0::Ede {
            info_code: 15,
            extra_text: s1.clone(),
        },
        Edns0::Reporting(rname.clone()),
    ]);
    let mut m = Msg {
        question: vec![Question {
            name: qname.clone(),
            qtype: TYPE_A,
            qclass: CLASS_INET,
        }],
        answer: vec![
            rr(&rname, TYPE_CNAME, RData::Cname(qname.clone())),
            rr(&qname, TYPE_TXT, RData::Txt(vec![s1.clone(), s2.clone()])),
            rr(
                &qname,
                TYPE_MX,
                RData::Mx {
                    preference: 1,
                    mx: rname.clone(),
                },
            ),
            rr(
                &qname,
                TYPE_NAPTR,
                RData::Other(vec![
                    Value::Int(0),
                    Value::Int(0),
                    bytes(&s2),
                    Value::Bytes(vec![]),
                    Value::Bytes(vec![]),
                    bytes(&rname),
                ]),
            ),
        ],
        ns: vec![rr(
            &qname,
            TYPE_SOA,
            RData::Soa(Box::new(Soa {
                ns: rname.clone(),
                mbox: qname.clone(),
                ..Soa::default()
            })),
        )],
        extra: vec![
            rr(
                &rname,
                TYPE_URI,
                RData::Other(vec![Value::Int(0), Value::Int(0), bytes(&s1)]),
            ),
            rr(
                &qname,
                TYPE_CAA,
                RData::Other(vec![Value::Int(0), bytes(&s2), bytes(&s1)]),
            ),
            opt,
        ],
        ..Msg::default()
    };
    let mut out = vec![];
    describe(&mut out, &mut m);
    truncate(&mut out, &mut m, 512);

    Ok(out)
}

fn reply(a: &[Vec<u8>]) -> Outcome {
    let req = Msg::unpack(&a[0]).map_err(|e| e.to_string().into_bytes())?;
    let mut m = Msg::default();
    m.set_rcode(&req, num(&a[1]) as u16);
    m.set_edns0(num(&a[2]) as u16, num(&a[3]) == 1);
    let mut out = vec![];
    describe(&mut out, &mut m);

    Ok(out)
}

fn subnet(a: &[Vec<u8>]) -> Outcome {
    let address: Option<IpAddr> = match a[0].len() {
        4 => Some(<[u8; 4]>::try_from(&a[0][..]).unwrap().into()),
        16 => Some(<[u8; 16]>::try_from(&a[0][..]).unwrap().into()),
        _ => None,
    };
    let mut m = Msg::default();
    m.set_edns0(512, false);
    m.extra[0].data = RData::Opt(vec![Edns0::Subnet(Subnet {
        family: num(&a[1]) as u16,
        source_netmask: num(&a[2]) as u8,
        source_scope: 0,
        address,
    })]);
    let mut out = vec![];
    describe(&mut out, &mut m);

    Ok(out)
}

fn names(a: &[Vec<u8>]) -> Outcome {
    let mut out = format!("{} ", is_fqdn(&a[0])).into_bytes();
    out.extend(fqdn(&a[0]));

    Ok(out)
}

fn tables(a: &[Vec<u8>]) -> Outcome {
    let n = num(&a[0]) as u16;
    let (t, r) = (string_to_type(&a[1]), string_to_rcode(&a[1]));

    Ok(format!(
        "{} {} {:?} {:?} {:?} {} {} {} {}",
        type_text(n),
        class_text(n),
        type_to_string(n).unwrap_or_default(),
        rcode_to_string(n).unwrap_or_default(),
        class_to_string(n).unwrap_or_default(),
        t.unwrap_or_default(),
        t.is_some(),
        r.unwrap_or_default(),
        r.is_some(),
    )
    .into_bytes())
}

fn text(n: usize) -> Vec<u8> {
    n.to_string().into_bytes()
}

pub fn all() -> Vec<Op> {
    vec![
        Op {
            name: "unpack",
            run: unpack,
            random: |rng| {
                let size = if rng.chance(2) {
                    512 + rng.below(200)
                } else {
                    rng.below(5000)
                };

                vec![generate::message(rng), text(size)]
            },
        },
        Op {
            name: "build",
            run: build,
            random: |rng| {
                let name = |rng: &mut Rng| generate::presentation_name(rng);

                vec![
                    name(rng),
                    name(rng),
                    generate::escaped_text(rng),
                    generate::escaped_text(rng),
                ]
            },
        },
        Op {
            name: "reply",
            run: reply,
            random: |rng| {
                let rcode = if rng.chance(8) {
                    rng.below(5000)
                } else {
                    rng.below(24)
                };

                vec![
                    generate::message(rng),
                    text(rcode),
                    text(rng.below(65536)),
                    text(rng.below(2)),
                ]
            },
        },
        Op {
            name: "subnet",
            run: subnet,
            random: |rng| {
                let n = [0, 4, 16][rng.below(3)];
                let mut ip: Vec<u8> = (0..n).map(|_| rng.u64() as u8).collect();
                if n == 16 && rng.chance(3) {
                    ip[..12].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255]);
                }
                let bits = if rng.chance(3) {
                    rng.below(256)
                } else {
                    rng.below(33)
                };

                vec![ip, text(rng.below(4)), text(bits)]
            },
        },
        Op {
            name: "names",
            run: names,
            random: |rng| vec![generate::presentation_name(rng)],
        },
        Op {
            name: "tables",
            run: tables,
            random: |rng| {
                let n = if rng.chance(2) {
                    rng.below(300)
                } else {
                    rng.below(65536)
                };
                let s = rng.pick(&[
                    "A", "NSAP-PTR", "None", "Reserved", "NOTIMPL", "NOTIMP", "BADVERS", "BADSIG",
                    "ANY", "IN", "a", "", "TYPE1", "RESINFO",
                ]);

                vec![text(n), s.as_bytes().to_vec()]
            },
        },
    ]
}
