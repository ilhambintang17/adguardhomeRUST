use agh_base::bytestring::lossy;
use agh_base::hostsfile::{DefaultStorage, Record, Storage as _, default_hosts_paths, parse_named};
use agh_base::netip::Addr;
use agh_base::quote::{join_slice, quote, quote_slice};

use super::netip::limit_long_zones;
use super::outcome;
use crate::common::{Args, Op, Outcome, Rng};

const LINES: &[&str] = &[
    "",
    "# comment",
    "1.2.3.4",
    "1.2.3.4 ",
    "1.2.3.4 host1 host2",
    "1.2.3.4 Host.One host.one HOST.ONE",
    "::1 localhost ip6-localhost # comment",
    "::ffff:1.2.3.4 mapped",
    "fe80::1%eth0 zoned.host",
    "256.1.2.3 host",
    "1.2.3.4 good.host bad._host",
    "1.2.3.4 _bad good",
    "\t 1.2.3.4\t\thost.example\t ",
    ":: .",
    "1.2.3.4 host.",
    "1.2.3.4 xn--e1afmkfd.xn--p1ai пример.рф",
    "1.2.3.4 a.123",
    "0.0.0.0 ads.example.com tracker.example.com",
];

const TOKENS: &[&str] = &[
    " ", "\t", "\n", "\r\n", "\r", "#", ".", "..", "-", "_", "%", ":", "::", "1", "255", "a", "A",
    "host", "xn--", "é", "\u{212a}", "\u{a0}", "\x0b", "\0", "*",
];

fn record_text(r: &Record) -> String {
    format!(
        "({};{};{})",
        r.addr,
        quote(&r.source),
        quote_slice(&r.names)
    )
}

fn record_op(a: &[Vec<u8>]) -> Outcome {
    let mut rec = Record::default();
    let err = match rec.unmarshal_text(&a[0]) {
        Ok(()) => "<nil>".to_owned(),
        Err(e) => quote(e.to_string()),
    };

    Ok(format!(
        "{err}|{}|{}|{}",
        rec.addr,
        quote_slice(&rec.names),
        quote(rec.to_text())
    )
    .into_bytes())
}

fn storage_text(storage: &DefaultStorage) -> Vec<u8> {
    let mut addrs: Vec<(Addr, String)> = vec![];
    storage.range_names(|addr, names| {
        assert_eq!(storage.by_addr(addr), names);
        addrs.push((addr, quote_slice(names)));
        true
    });
    addrs.sort_by_key(|a| a.0);

    let mut hosts: Vec<(String, String)> = vec![];
    storage.range_addrs(|host, ips| {
        assert_eq!(storage.by_name(&host.to_ascii_uppercase()), ips);
        hosts.push((host.to_owned(), join_slice(ips)));
        true
    });
    hosts.sort();

    let addrs: Vec<_> = addrs.iter().map(|(a, n)| format!("{a}={n}")).collect();
    let hosts: Vec<_> = hosts
        .iter()
        .map(|(h, a)| format!("{}={a}", quote(h)))
        .collect();

    format!("{}|{}", addrs.join(","), hosts.join(",")).into_bytes()
}

fn parse_op(a: &[Vec<u8>]) -> Outcome {
    let src = lossy(&a[0]);
    let data = a[2].as_slice();
    if a[1] == b"storage" {
        return outcome(
            DefaultStorage::from_named_readers([(src.as_ref(), data)]),
            |s| storage_text(&s),
        );
    }

    let mut recs: Vec<Record> = vec![];
    let err = match parse_named(&mut recs, &src, data) {
        Ok(()) => "<nil>".to_owned(),
        Err(e) => quote(e.to_string()),
    };
    let recs: Vec<_> = recs.iter().map(record_text).collect();

    Ok(format!("{err}|{}", recs.join(",")).into_bytes())
}

fn paths_op(_: &[Vec<u8>]) -> Outcome {
    Ok(quote_slice(default_hosts_paths()).into_bytes())
}

fn random_line(rng: &mut Rng) -> Vec<u8> {
    let mut line = rng.mutate(LINES, TOKENS);
    limit_long_zones(&mut line);

    line
}

fn random_record(rng: &mut Rng) -> Args {
    vec![random_line(rng)]
}

fn random_parse(rng: &mut Rng) -> Args {
    let mut data = vec![];
    for _ in 0..rng.below(8) {
        if rng.chance(2) {
            data.extend_from_slice(rng.pick(LINES).as_bytes());
        } else {
            data.extend(random_line(rng));
        }
        data.extend_from_slice(rng.pick(&["\n", "\n", "\r\n", ""]).as_bytes());
    }
    // Lines around the size limit of the scanner.
    if rng.chance(2000) {
        let len = [4095, 4096, 4097, 65534, 65535, 65536, 65537][rng.below(7)];
        let mut long = b"1.2.3.4 long # ".to_vec();
        long.resize(len, b'x');
        if rng.chance(2) {
            long.push(b'\n');
        }
        long.extend(data);
        data = long;
    }

    vec![
        rng.pick(&["", "/etc/hosts", "a \"b\""]).as_bytes().to_vec(),
        rng.pick(&["parse", "storage"]).as_bytes().to_vec(),
        data,
    ]
}

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "hostsfile_record_unmarshal",
            run: record_op,
            random: random_record,
        },
        Op {
            name: "hostsfile_parse",
            run: parse_op,
            random: random_parse,
        },
        Op {
            name: "hostsfile_default_paths",
            run: paths_op,
            random: |_| vec![],
        },
    ]
}
