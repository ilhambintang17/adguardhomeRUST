use super::*;

fn text<T: fmt::Debug>(res: Result<T, Error>) -> String {
    res.unwrap_err().to_string()
}

/// `n` times the letter `a`.
fn a(n: usize) -> String {
    "a".repeat(n)
}

#[test]
fn join_host_port_like_go() {
    for (host, port, want) in [
        ("", 0, ":0"),
        ("host", 12345, "host:12345"),
        ("1.2.3.4", 12345, "1.2.3.4:12345"),
        ("1234::5678", 12345, "[1234::5678]:12345"),
        ("[1234::5678]", 12345, "[1234::5678]:12345"),
        ("1234::5678%lo", 12345, "[1234::5678%lo]:12345"),
    ] {
        assert_eq!(join_host_port(host, port), want);
    }
}

#[test]
fn split_host_port_like_go() {
    for (s, want) in [
        ("1.2.3.4:12345", ("1.2.3.4", 12345)),
        ("[1234::5678]:12345", ("1234::5678", 12345)),
        ("[1234::5678%lo]:12345", ("1234::5678%lo", 12345)),
        ("example.com:12345", ("example.com", 12345)),
    ] {
        assert_eq!(split_host_port(s).unwrap(), want);
        assert_eq!(split_host(s).unwrap(), want.0);
        let hp = HostPort::parse(s).unwrap();
        assert_eq!((hp.host.as_str(), hp.port), want);
        assert_eq!(hp.to_string(), s);
    }

    for (s, want) in [
        (
            "example.com:!!!",
            r#"parsing port: strconv.ParseUint: parsing "!!!": invalid syntax"#,
        ),
        (
            "example.com:99999",
            r#"parsing port: strconv.ParseUint: parsing "99999": value out of range"#,
        ),
        (
            "[1234::5678:12345",
            "address [1234::5678:12345: missing ']' in address",
        ),
        ("1:2:3", "address 1:2:3: too many colons in address"),
        ("a", "address a: missing port in address"),
        ("", "missing port in address"),
    ] {
        assert_eq!(text(split_host_port(s)), want);
        assert_eq!(
            text(HostPort::parse(s)),
            format!("bad hostport address \"{s}\": {want}")
        );
    }

    assert_eq!(split_host("example.com").unwrap(), "example.com");
    assert_eq!(split_host("").unwrap(), "");
    let err = split_host("a:b:c").unwrap_err();
    assert_eq!(
        err.find::<AddrError>().unwrap().kind,
        AddrErrorKind::TooManyColons
    );
}

#[test]
fn domain_names() {
    for name in ["example.com", "пример.рф", "_non-ldh-domain_.tld"] {
        validate_domain_name(name).unwrap();
    }

    let long = a(64);
    for (name, want) in [
        ("xn---.com", r#"idna: invalid label "-""#.to_owned()),
        (
            "example.com-",
            r#"bad top-level domain name label "com-": bad top-level domain name label rune '-'"#
                .to_owned(),
        ),
        (
            &format!("example.{long}"),
            format!(
                "bad top-level domain name label \"{long}\": \
                 top-level domain name label is too long: got 64, max 63"
            ),
        ),
        (
            "example.123",
            r#"bad top-level domain name label "123": all octets are numeric"#.to_owned(),
        ),
        ("", "domain name is empty".to_owned()),
        (
            "!!!",
            r#"bad top-level domain name label "!!!": bad top-level domain name label rune '!'"#
                .to_owned(),
        ),
        (
            &a(255),
            "domain name is too long: got 255, max 253".to_owned(),
        ),
        (
            &format!("{long}.com"),
            format!(
                "bad domain name label \"{long}\": domain name label is too long: got 64, max 63"
            ),
        ),
        (
            "example..com",
            r#"bad domain name label "": domain name label is empty"#.to_owned(),
        ),
    ] {
        assert_eq!(
            text(validate_domain_name(name)),
            format!("bad domain name \"{name}\": {want}")
        );
    }
}

#[test]
fn hostnames() {
    for name in ["example.com", "пример.рф", "e"] {
        validate_hostname(name).unwrap();
        assert!(is_valid_hostname(name));
    }

    let long = a(64);
    for (name, want) in [
        ("xn---.com", r#"idna: invalid label "-""#.to_owned()),
        ("", "hostname is empty".to_owned()),
        (
            "!!!",
            r#"bad top-level domain name label "!!!": bad top-level domain name label rune '!'"#
                .to_owned(),
        ),
        (&a(255), "hostname is too long: got 255, max 253".to_owned()),
        (
            &format!("{long}.com"),
            format!("bad hostname label \"{long}\": hostname label is too long: got 64, max 63"),
        ),
        (
            "example..com",
            r#"bad hostname label "": hostname label is empty"#.to_owned(),
        ),
        (
            "example.-aa.com",
            r#"bad hostname label "-aa": bad hostname label rune '-'"#.to_owned(),
        ),
        (
            "example-.aa.com",
            r#"bad hostname label "example-": bad hostname label rune '-'"#.to_owned(),
        ),
        (
            "example.a!!!.com",
            r#"bad hostname label "a!!!": bad hostname label rune '!'"#.to_owned(),
        ),
        (
            "example.123",
            r#"bad top-level domain name label "123": all octets are numeric"#.to_owned(),
        ),
        (
            "example._bad",
            r#"bad top-level domain name label "_bad": bad top-level domain name label rune '_'"#
                .to_owned(),
        ),
        (
            &format!("example.{long}"),
            format!(
                "bad top-level domain name label \"{long}\": \
                 top-level domain name label is too long: got 64, max 63"
            ),
        ),
        (
            "example.",
            r#"bad top-level domain name label "": top-level domain name label is empty"#
                .to_owned(),
        ),
    ] {
        assert_eq!(
            text(validate_hostname(name)),
            format!("bad hostname \"{name}\": {want}")
        );
        assert!(!is_valid_hostname(name));
    }
}

#[test]
fn subdomains_like_go() {
    assert_eq!(subdomains("").count(), 0);
    assert_eq!(
        subdomains("sub.example.com").collect::<Vec<_>>(),
        ["sub.example.com", "example.com", "com"]
    );
    assert_eq!(subdomains("a.").collect::<Vec<_>>(), ["a.", ""]);

    assert!(is_subdomain("sub.domain.example", "domain.example"));
    assert!(!is_subdomain("domain.example", "domain.example"));
    assert!(!is_subdomain("bad.example", "domain.example"));
    assert!(!is_subdomain("notdomain.example", "domain.example"));
    assert!(!is_subdomain(".domain.example", "domain.example"));
    assert!(is_immediate_subdomain("a.example", "example"));
    assert!(!is_immediate_subdomain("b.a.example", "example"));
}

#[test]
fn macs() {
    let short = "00:00:5e:00:53:01";
    for s in [short, "00-00-5E-00-53-01", "0000.5e00.5301", "00005e005301"] {
        assert!(is_valid_mac_string(s.as_bytes()));
        assert_eq!(Mac::parse(s).unwrap().to_string(), short);
    }

    assert_eq!(
        Mac::parse("!!!").unwrap_err().to_string(),
        "address !!!: invalid MAC address"
    );
    assert_eq!(
        text(validate_mac(&[])),
        r#"bad mac address "": mac address is empty"#
    );
    assert_eq!(
        text(Mac::from_slice(&[0xab])),
        r#"bad mac address "ab": bad mac address length 1, allowed: [6 8 20]"#
    );
}

#[test]
fn ips() {
    let v4 = Addr::from_4([1, 2, 3, 4]);
    let mapped = v4.as_16();

    assert_eq!(ip_to_addr(&[1, 2, 3, 4], AddrFamily::V4).unwrap(), v4);
    assert_eq!(ip_to_addr(&mapped, AddrFamily::V4).unwrap(), v4);
    assert_eq!(
        ip_to_addr(&[1, 2, 3, 4], AddrFamily::V6).unwrap(),
        Addr::from_16(mapped)
    );
    assert_eq!(ip_to_addr_no_mapped(&mapped).unwrap(), v4);
    for (ip, family, want) in [
        (&[][..], AddrFamily::V4, "nil ip"),
        (
            &[1; 16],
            AddrFamily::V4,
            "bad ipv4 net.IP 101:101:101:101:101:101:101:101",
        ),
        (&[1; 5], AddrFamily::V4, "bad ipv4 net.IP ?0101010101"),
        (&[1; 5], AddrFamily::V6, "bad net.IP value <nil>"),
    ] {
        assert_eq!(text(ip_to_addr(ip, family)), want);
    }

    assert_eq!(parse_ip("::ffff:1.2.3.4").unwrap(), v4);
    assert_eq!(text(parse_ip("::1%lo")), r#"bad ip address "::1%lo""#);
    assert_eq!(text(parse_ipv4("::1")), r#"bad ipv4 address "::1""#);
    assert_eq!(text(parse_ipv4("!!!")), r#"bad ipv4 address "!!!""#);

    assert!(is_valid_ip_string("::1%lo"));
    assert!(is_valid_ip_string("1:2:3:4:5:6:7:1.2.3.4"));
    assert!(!is_valid_ip_string("1:2:3:4:5:6:7:8:1.2.3.4"));
    assert!(is_valid_ip_port_string("[::1]:00053"));
    assert!(!is_valid_ip_port_string("::1:53"));
    assert!(is_valid_ip_prefix_string("::1/128"));
    assert!(!is_valid_ip_prefix_string("1.2.3.4/33"));
    assert!(!is_valid_ip_prefix_string("::1%lo/64"));

    let v6 = Addr::V6_LOCALHOST;
    let mut addrs = [Addr::INVALID, v6.clone(), Addr::INVALID, v4.clone()];
    sort_prefer_ipv4(&mut addrs);
    assert_eq!(
        addrs,
        [v4.clone(), v6.clone(), Addr::INVALID, Addr::INVALID]
    );
    sort_prefer_ipv6(&mut addrs);
    assert_eq!(addrs, [v6, v4, Addr::INVALID, Addr::INVALID]);

    assert_eq!(AddrFamily::from_rr_type(1).to_string(), "ipv4");
    assert_eq!(AddrFamily::from_rr_type(28).to_string(), "ipv6");
    assert_eq!(AddrFamily::from_rr_type(5).to_string(), "none");
}

#[test]
fn prefixes() {
    let p = |s: &str| netip::Prefix::parse(s).unwrap();
    for (s, want) in [
        ("1.2.3.4/16", "1.2.3.4/16"),
        ("1.2.3.4", "1.2.3.4/32"),
        ("::1", "::1/128"),
    ] {
        assert_eq!(Prefix::from_text(s).unwrap().0, p(want));
    }
    assert_eq!(
        text(Prefix::from_text("1.2.3.4/33")),
        r#"netip.ParsePrefix("1.2.3.4/33"): prefix length out of range"#
    );
    assert_eq!(
        text(Prefix::from_text("!!!")),
        r#"ParseAddr("!!!"): unable to parse IP"#
    );

    let set: Vec<netip::Prefix> = unembed_prefixes(&[Prefix(p("10.0.0.0/8")), Prefix(p("::/64"))]);
    let sets: [&dyn SubnetSet; 3] = [&set, &set[0], &|a: Addr| a.is_4()];
    for s in sets {
        assert!(s.contains(Addr::from_4([10, 1, 2, 3])));
        assert!(!s.contains(Addr::parse("fe80::1").unwrap()));
    }
}

/// The digits of the IPv6 names in the tests of golibs.
const V6_TAIL: &str = "0.0.0.0.0.0.0.0.0.0.0.0.4.3.2.1.ip6.arpa";

#[test]
fn reversed_addresses() {
    let v6 = "f.e.d.c.0.0.0.0.0.0.0.0.0.0.0.0.";
    for (name, want) in [
        ("4.3.2.1.in-addr.arpa".to_owned(), "1.2.3.4"),
        ("4.3.2.1.In-Addr.Arpa.".to_owned(), "1.2.3.4"),
        (format!("{v6}{V6_TAIL}"), "1234::cdef"),
        (format!("{}{V6_TAIL}", v6.to_uppercase()), "1234::cdef"),
    ] {
        let addr = Addr::parse(want).unwrap();
        assert_eq!(ip_from_reversed_addr(&name).unwrap(), addr);
        assert_eq!(prefix_from_reversed_addr(&name).unwrap().addr(), addr);
        assert_eq!(
            ip_to_reversed_addr(addr).unwrap(),
            name.to_lowercase().trim_end_matches('.')
        );
    }
    assert_eq!(
        text(ip_to_reversed_addr(Addr::INVALID)),
        r#"bad ip address "<nil>""#
    );

    let v6 = |digits: &str| format!("{digits}.{V6_TAIL}");
    for (name, want) in [
        (
            ".0.0.127.in-addr.arpa".to_owned(),
            r#"bad domain name label "": domain name label is empty"#,
        ),
        (
            "1.0.z.127.in-addr.arpa".to_owned(),
            r#"ParseAddr("1.0.z.127"): unexpected character (at "z.127")"#,
        ),
        (
            v6("4.3.2.1.d.c.b.a.0.z.0.0.0.0.0.0"),
            "bad arpa domain name rune 'z'",
        ),
        (
            v6("3.2.1.d.c.b.a.z.0.0.0.0.0.0.0"),
            "bad arpa domain name length 70, allowed: 72",
        ),
        (
            v6("4.3.2.1.dbc.b.a.0.0.0.0.0.0.0.0"),
            "not a full reversed ip address",
        ),
        (
            "valid.domain.example".to_owned(),
            "not a full reversed ip address",
        ),
        ("in-addr.arpa".to_owned(), "not a full reversed ip address"),
    ] {
        assert_eq!(
            text(ip_from_reversed_addr(&name)),
            format!("bad arpa domain name \"{name}\": {want}")
        );
    }
    assert!(
        ip_from_reversed_addr("valid.domain.example")
            .unwrap_err()
            .is(ERR_NOT_A_REVERSED_IP)
    );
}

#[test]
fn reversed_networks() {
    let v6 = format!("1.{V6_TAIL}");
    for (name, want) in [
        ("10.in-addr.arpa", "10.0.0.0/8"),
        ("2.1.in-addr.arpa.", "1.2.0.0/16"),
        ("in-addr.arpa", "0.0.0.0/0"),
        ("ip6.arpa", "::/0"),
        (&v6, "1234:0:0:0:1000::/68"),
    ] {
        let want = netip::Prefix::parse(want).unwrap();
        assert_eq!(prefix_from_reversed_addr(name).unwrap(), want);
        assert_eq!(extract_reversed_addr(name).unwrap(), want);
        let name = format!("some.domain.{name}");
        assert_eq!(extract_reversed_addr(name).unwrap(), want);
    }

    let long = format!("5.4.3.2.1.d.c.b.a.a.0.0.0.0.0.0.0.{V6_TAIL}");
    for (name, want) in [
        (
            "0.01.in-addr.arpa",
            r#"bad domain name label "01": leading zero is forbidden at this position"#,
        ),
        (
            "256.in-addr.arpa",
            r#"strconv.ParseUint: parsing "256": value out of range"#,
        ),
        (
            "z.in-addr.arpa",
            r#"strconv.ParseUint: parsing "z": invalid syntax"#,
        ),
        ("5.4.3.2.1.in-addr.arpa", "not a reversed ip network"),
        ("zip6.arpa", "not a reversed ip network"),
        ("z.ip6.arpa", "bad arpa domain name rune 'z'"),
        ("10.ip6.arpa", "not a reversed ip network"),
        (&long, "arpa domain name is too long: got 74, max 72"),
        ("valid.domain.example", "not a reversed ip network"),
    ] {
        assert_eq!(
            text(prefix_from_reversed_addr(name)),
            format!("bad arpa domain name \"{name}\": {want}")
        );
    }
    assert!(
        extract_reversed_addr("bad-in-addr.arpa")
            .unwrap_err()
            .is(ERR_NOT_A_REVERSED_SUBNET)
    );
}

/// Tests the first and the last address of each network, and the ones next to
/// it.
fn check_networks(networks: &[&str], f: fn(Addr) -> bool) {
    let set: Vec<_> = networks
        .iter()
        .map(|s| netip::Prefix::parse(s).unwrap())
        .collect();
    for p in &set {
        let first = p.addr();
        let mut last = first.octets().to_vec();
        for (i, b) in last.iter_mut().enumerate() {
            let host_bits = (8 * (i as i32 + 1) - p.bits()).clamp(0, 8) as u32;
            *b |= (0xff_u32 >> (8 - host_bits)) as u8;
        }
        let last = Addr::from_slice(&last).unwrap();
        for addr in [first.clone(), last.clone(), first.prev(), last.next()] {
            assert_eq!(
                f(addr.clone()),
                set.contains(addr.clone()),
                "{addr} near {p}"
            );
        }
    }
    assert!(!f(Addr::INVALID));
    assert!(!f(Addr::parse("::ffff:127.0.0.1").unwrap()));
}

const LOCALLY_SERVED: [&str; 14] = [
    "10.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "255.255.255.255/32",
    "::/128",
    "::1/128",
    "2001:db8::/32",
    "fd00::/8",
    "fe80::/10",
];

#[test]
fn known_networks() {
    check_networks(&LOCALLY_SERVED, is_locally_served);

    let mut special = vec![
        "0.0.0.0/8",
        "100.64.0.0/10",
        "192.0.0.0/24",
        "192.88.99.0/24",
        "198.18.0.0/15",
        "240.0.0.0/4",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2002::/16",
        "2620:4f:8000::/48",
        "fc00::/7",
    ];
    special.extend(LOCALLY_SERVED);
    check_networks(&special, is_special_purpose);
}

#[test]
fn sorting_many_invalid_addresses() {
    let v4 = Addr::V4_LOCALHOST;
    let v6 = Addr::V6_LOCALHOST;
    let mut addrs: Vec<_> = (0..3000)
        .map(|i| match i * 7 % 5 {
            0 => v4.clone(),
            1 => v6.clone(),
            _ => Addr::INVALID,
        })
        .collect();
    let want = |first: &Addr, second: &Addr| {
        [(first, 600), (second, 600), (&Addr::INVALID, 1800)]
            .into_iter()
            .flat_map(|(a, n)| std::iter::repeat_n(a.clone(), n))
            .collect::<Vec<_>>()
    };

    sort_prefer_ipv4(&mut addrs);
    assert_eq!(addrs, want(&v4, &v6));
    sort_prefer_ipv6(&mut addrs);
    assert_eq!(addrs, want(&v6, &v4));
}
