//! Tests of `miekg/dns` for the parts that are ported.  Records are built by
//! hand, since the zone file parser is not ported.

#![expect(clippy::unwrap_used, reason = "tests fail on errors")]

use std::net::{Ipv4Addr, Ipv6Addr};

use agh_dnsmsg::*;

fn name(s: impl AsRef<str>) -> Name {
    s.as_ref().as_bytes().to_vec()
}

fn rr(owner: &str, rtype: u16, data: RData) -> Record {
    Record::new(name(owner), rtype, 10, data)
}

fn srv(owner: &str, target: String) -> Record {
    rr(
        owner,
        TYPE_SRV,
        RData::Srv {
            priority: 0,
            weight: 0,
            port: 80,
            target: target.into_bytes(),
        },
    )
}

fn a(owner: &str, last: u8) -> Record {
    rr(owner, TYPE_A, RData::A(Some(Ipv4Addr::new(10, 0, 0, last))))
}

fn question(qname: &str, qtype: u16) -> Msg {
    let mut m = Msg::default();
    m.set_question(name(qname), qtype);

    m
}

fn reply(req: &Msg) -> Msg {
    let mut m = Msg::default();
    m.set_reply(req);

    m
}

const LARGE: &str = "large.example.com.";

fn large_srvs(n: u32) -> Vec<Record> {
    (1..n)
        .map(|i| srv(LARGE, format!("10-0-0-{i}.default.pod.k8s.example.com.")))
        .collect()
}

/// The number of answer, authority, and additional records.
fn counts(m: &Msg) -> [usize; 3] {
    [m.answer.len(), m.ns.len(), m.extra.len()]
}

#[test]
fn truncate_answer_and_extra() {
    let m = question(LARGE, TYPE_SRV);
    for extra in [false, true] {
        let mut r = reply(&m);
        if extra {
            r.extra = large_srvs(200);
        } else {
            r.answer = large_srvs(200);
        }
        r.truncate(MIN_MSG_SIZE);
        assert!(r.wire_len() <= MIN_MSG_SIZE);
        assert!(r.truncated);
        let want = if extra { [0, 0, 8] } else { [8, 0, 0] };
        assert_eq!(counts(&r), want);
    }
}

#[test]
fn truncate_keeps_opt_last() {
    for (size, answers, extras, want) in
        [(4096_u16, 0, 200, [0, 0, 72]), (2048, 33, 33, [32, 0, 12])]
    {
        let mut m = question(LARGE, TYPE_SRV);
        m.set_edns0(size, true);
        let mut r = reply(&m);
        r.answer = large_srvs(answers.max(1));
        r.extra = if answers == 0 {
            large_srvs(extras)
        } else {
            (1..extras)
                .map(|i| a("10-0-0-1.default.pod.k8s.example.com.", i as u8))
                .collect()
        };
        r.set_edns0(size, true);

        r.truncate(size.into());
        assert!(r.wire_len() <= usize::from(size));
        assert!(r.truncated);
        assert_eq!(counts(&r), want);
        assert_eq!(r.extra.last().unwrap().rtype, TYPE_OPT);
    }
}

#[test]
fn truncation() {
    let owner = "http.service.tcp.srv.k8s.example.org.";
    let mut base = Msg {
        answer: (0..61)
            .map(|i| {
                srv(
                    owner,
                    format!("10-144-230-{i}.default.pod.k8s.example.org."),
                )
            })
            .collect(),
        ..Msg::default()
    };
    base.extra = (0..5)
        .map(|i| a(&format!("ip-10-10-52-5{i}.subdomain.example.org."), 50 + i))
        .collect();
    base.ns = (0..5)
        .map(|i| {
            rr(
                "srv.subdomain.example.org.",
                TYPE_NS,
                RData::Ns(name(format!("ip-10-10-33-6{i}.subdomain.example.org."))),
            )
        })
        .collect();

    for size in (1024_u16..=4096).step_by(12) {
        let mut m = question(owner, TYPE_SRV);
        m.set_edns0(size, true);
        let mut copy = base.clone();
        copy.set_reply(&m);
        copy.truncate(size.into());
        assert!(copy.wire_len() <= usize::from(size), "{size}");
        // The additional section includes the OPT record.
        let want = match size {
            1024 => Some([16, 0, 0]),
            2044 => Some([32, 0, 0]),
            3064 => Some([49, 0, 0]),
            4096 => Some([61, 5, 5]),
            _ => None,
        };
        if let Some(want) = want {
            assert_eq!(counts(&copy), want, "{size}");
        }
    }
}

#[test]
fn truncate_exact() {
    let mut m = question(LARGE, TYPE_SRV);
    m.set_edns0(867, false);
    let mut r = reply(&m);
    r.answer = (1..200).map(|i| a(LARGE, i)).collect();
    r.truncate(867);
    assert!(r.wire_len() <= 867);
    assert_eq!(r.answer.len(), 52);
}

/// The predicted length is the packed one, or more.
fn check_len(m: &Msg, exact: bool) {
    let packed = m.pack().unwrap().len();
    if exact {
        assert_eq!(m.wire_len(), packed);
    } else {
        assert!(m.wire_len() >= packed);
    }
}

#[test]
fn compressed_lengths() {
    let mut m = question("miek.nl.", TYPE_MX);
    let uncompressed = m.wire_len();
    m.compress = true;
    assert_eq!(m.wire_len(), uncompressed);

    let owner = "12345678901234567890123456789012345.12345678.123.";
    let mx = rr(
        owner,
        TYPE_MX,
        RData::Mx {
            preference: 10,
            mx: name(owner),
        },
    );
    for answer in [vec![a(owner, 1)], vec![mx.clone(), mx]] {
        let mut m = question(owner, TYPE_ANY);
        m.answer = answer;
        m.compress = true;
        check_len(&m, false);
    }

    check_len(&Msg::default(), true);

    let mut m = question("www.example.com.", TYPE_A);
    m.question.push(m.question[0].clone());
    m.compress = true;
    check_len(&m, true);
}

/// `TestMsgLength2`: replies from real servers.
#[test]
fn real_replies() {
    for case in include_str!("cases/replies.txt").lines() {
        let wire: Vec<u8> = (0..case.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&case[i..i + 2], 16).unwrap())
            .collect();
        // Some of them end early, which is an error that keeps what was read.
        let mut m = Msg::default();
        let _ = m.unpack_from(&wire);
        for compress in [true, false] {
            m.compress = compress;
            check_len(&m, true);
        }
    }
}

#[test]
fn large_compressed_lengths() {
    let mut m = question(LARGE, TYPE_ANY);
    m.compress = true;
    for i in 0..250 {
        let target = format!("host-redis-1-{i}.test.acme.com.node.dc1.consul.");
        m.answer.push(srv("redis.service.consul.", target.clone()));
        m.extra.push(rr(
            &target,
            TYPE_CNAME,
            RData::Cname(name(format!("fx-{i}.test.acme.com."))),
        ));
        if i % 50 == 0 {
            check_len(&m, true);
        }
    }
    check_len(&m, true);
}

#[test]
fn many_compression_pointers() {
    let mut m = question("example.org.", TYPE_NS);
    m.compress = true;
    let mut domain = "a.".to_owned();
    while domain.len() < 255 {
        m.answer
            .push(rr(&domain, TYPE_NS, RData::Ns(name("example.org."))));
        Msg::unpack(&m.pack().unwrap()).unwrap();
        domain.push_str("a.");
    }
}

#[test]
fn nsec_bitmap_round_trip() {
    let owner = "some-very-long-ownername.com.";
    let mut m = Msg {
        compress: true,
        ..Msg::default()
    };
    m.answer = vec![
        rr(owner, TYPE_NS, RData::Ns(name("ns1.server.com."))),
        rr(
            owner,
            TYPE_NSEC,
            RData::Other(vec![
                Value::Bytes(name("a.com.")),
                Value::Types(vec![TYPE_NS, TYPE_NSEC]),
            ]),
        ),
    ];
    let got = Msg::unpack(&m.pack().unwrap()).unwrap();
    assert_eq!(got.answer[1].data, m.answer[1].data);
}

#[test]
fn len_of_records_without_data() {
    for t in [TYPE_A, TYPE_AAAA, TYPE_L32] {
        let m = Msg {
            answer: vec![rr("example.org.", t, RData::empty(t))],
            ..Msg::default()
        };
        // The preference of L32 is written even without an address.
        check_len(&m, true);
    }
}

#[test]
fn extended_rcode() {
    let req = question("example.com.", TYPE_NS);
    for rcode in [RCODE_BAD_SIG, RCODE_BAD_COOKIE] {
        let mut m = reply(&req);
        m.set_edns0(DEFAULT_MSG_SIZE as u16, false);
        m.set_rcode(&req, rcode);
        let got = Msg::unpack(&m.pack().unwrap()).unwrap();
        assert_eq!(got.rcode, rcode);
        assert_eq!(m.rcode, rcode);
        assert_eq!(got.edns0().unwrap().extended_rcode(), 16);
    }

    let mut m = reply(&req);
    m.rcode = RCODE_BAD_COOKIE;
    assert_eq!(m.pack().unwrap_err().to_string(), "dns: bad extended rcode");
    m.rcode = 0x1000;
    assert_eq!(m.pack().unwrap_err().to_string(), "dns: bad rcode");
}

#[test]
fn opt_bits() {
    let mut opt = Record::opt(1232, false);
    assert!(!opt.do_bit());
    for do_bit in [true, true, false, false, true] {
        opt.set_do(do_bit);
        assert_eq!(opt.do_bit(), do_bit);
    }
    assert_eq!(opt.version(), 0);
    assert_eq!(opt.udp_size(), 1232);
}

#[test]
fn edns_options_round_trip() {
    let subnet = |family, bits, addr: &str| {
        Edns0::Subnet(Subnet {
            family,
            source_netmask: bits,
            source_scope: 0,
            address: Some(addr.parse().unwrap()),
        })
    };
    let options = vec![
        subnet(1, 32, "222.173.190.239"),
        subnet(2, 128, "2001:db8::68"),
        Edns0::Ul {
            lease: 0x0123_4567,
            key_lease: 0,
        },
        Edns0::Ul {
            lease: 0x7654_3210,
            key_lease: 0xfedc_ba98,
        },
        Edns0::Esu(b"sip:+123456789@test.domain".to_vec()),
        Edns0::TcpKeepalive(0),
        Edns0::TcpKeepalive(100),
    ];
    let mut m = Msg::default();
    m.set_edns0(4096, true);
    m.extra[0].data = RData::Opt(options.clone());
    let got = Msg::unpack(&m.pack().unwrap()).unwrap();
    assert_eq!(got.extra[0].data, RData::Opt(options));
}

fn svcb(value: Vec<SvcbParam>) -> Msg {
    Msg {
        answer: vec![rr(
            ".",
            TYPE_SVCB,
            RData::Svcb(Box::new(Svcb {
                priority: 1,
                target: name("."),
                value,
            })),
        )],
        ..Msg::default()
    }
}

/// `TestDecodeBadSVCB`.
#[test]
fn bad_svcb_values() {
    for (key, data, want) in [
        (
            SVCB_ALPN,
            &[3_u8, 0, 0][..],
            "bad svcbalpn: alpn array overflowing",
        ),
        (
            SVCB_NO_DEFAULT_ALPN,
            &[0],
            "bad svcbnodefaultalpn: no-default-alpn must have no value",
        ),
        (
            SVCB_PORT,
            &[],
            "bad svcbport: port length is not exactly 2 octets",
        ),
        (
            SVCB_IPV4HINT,
            &[0, 0, 0],
            "bad svcbipv4hint: ipv4 address byte array length is not a multiple of 4",
        ),
        (
            SVCB_IPV6HINT,
            &[0, 0, 0],
            "bas svcbipv6hint: ipv6 address byte array length not a multiple of 16",
        ),
        (
            SVCB_OHTTP,
            &[0],
            "bad svcbotthp: svcbotthp must have no value",
        ),
    ] {
        let value = vec![SvcbParam::Local {
            key,
            data: data.to_vec(),
        }];
        let wire = svcb(value).pack().unwrap();
        let got = Msg::unpack(&wire).unwrap_err().to_string();
        assert_eq!(got, format!("SVCB.Value: {want}"), "key {key}");
    }
}

#[test]
fn svcb_text() {
    for (alpn, want) in [
        (&b"h2"[..], "h2"),
        (b"\xfa", r"\250"),
        (b"some\"other,chars", r#"some\"other\\\044chars"#),
    ] {
        let mut out = vec![];
        SvcbParam::Alpn(vec![alpn.to_vec()]).text(&mut out);
        assert_eq!(out, want.as_bytes());
    }

    let m = svcb(vec![
        SvcbParam::Port(117),
        SvcbParam::Alpn(vec![b"h2".to_vec()]),
        SvcbParam::Ipv6Hint(vec![Ipv6Addr::LOCALHOST]),
    ]);
    let wire = m.pack().unwrap();
    // The keys are written in order, and read in that order.
    assert_eq!(
        String::from_utf8(Msg::unpack(&wire).unwrap().answer[0].data_bytes()).unwrap(),
        r#"1 . alpn="h2" port="117" ipv6hint="::1""#
    );
    let twice = svcb(vec![SvcbParam::Port(1), SvcbParam::Port(2)]);
    assert_eq!(
        twice.pack().unwrap_err().to_string(),
        "dns: repeated SVCB keys are not allowed"
    );
}

/// Go's `Unpack` into a used message keeps nothing of its sections.
#[test]
fn unpack_into_used_message() {
    let mut full = question("example.org.", TYPE_A);
    full.answer = vec![a("example.org.", 1)];
    full.ns = vec![a("ns.example.org.", 2)];
    full.extra = vec![a("extra.example.org.", 3)];
    let wire = full.pack().unwrap();

    // Only a header: all sections are cleared.
    let mut m = full.clone();
    m.unpack_from(&wire[..12]).unwrap();
    assert_eq!(counts(&m), [0, 0, 0]);
    assert!(m.question.is_empty());

    let other = question("example.net.", TYPE_A).pack().unwrap();
    let mut m = full.clone();
    m.unpack_from(&other).unwrap();
    assert_eq!(counts(&m), [0, 0, 0]);
    assert_eq!(m.question, Msg::unpack(&other).unwrap().question);

    // A broken answer loses that section.  As in Go, the later ones are not
    // reached and stay.
    let mut broken = reply(&full);
    broken.answer = vec![a("example.org.", 4)];
    let mut broken = broken.pack().unwrap();
    broken.pop();
    let mut m = full.clone();
    assert!(m.unpack_from(&broken).is_err());
    assert_eq!(counts(&m), [0, 1, 1]);
}
