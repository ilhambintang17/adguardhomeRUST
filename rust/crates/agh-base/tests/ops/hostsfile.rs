use std::io::Read;

use agh_base::bytestring::lossy;
use agh_base::hostsfile::{
    DefaultStorage, Record, Storage as _, default_hosts_paths, parse, parse_named,
};
use agh_base::netip::Addr;
use agh_base::quote::{quote, quote_slice};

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

fn record_text(r: &Record) -> Vec<u8> {
    let rest = format!(";{};{})", quote(&r.source), quote_slice(&r.names));

    [b"(".as_slice(), &r.addr.to_bytes(), rest.as_bytes()].concat()
}

fn record_op(a: &[Vec<u8>]) -> Outcome {
    let mut rec = Record::default();
    let err = match rec.unmarshal_text(&a[0]) {
        Ok(()) => "<nil>".to_owned(),
        Err(e) => quote(e.to_string()),
    };

    Ok([
        err.into_bytes(),
        rec.addr.to_bytes().to_vec(),
        quote_slice(&rec.names).into_bytes(),
        quote(rec.to_text()).into_bytes(),
    ]
    .join(&b'|'))
}

fn storage_text(storage: &DefaultStorage) -> Vec<u8> {
    let mut addrs: Vec<(Addr, String)> = vec![];
    storage.range_names(|addr, names| {
        assert_eq!(storage.by_addr(addr.clone()), names);
        addrs.push((addr, quote_slice(names)));
        true
    });
    addrs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hosts: Vec<(String, Vec<u8>)> = vec![];
    storage.range_addrs(|host, ips| {
        assert_eq!(storage.by_name(&host.to_ascii_uppercase()), ips);
        let ips: Vec<_> = ips.iter().map(|a| a.to_bytes().to_vec()).collect();
        hosts.push((
            host.to_owned(),
            [b"[".as_slice(), &ips.join(&b' '), b"]"].concat(),
        ));
        true
    });
    hosts.sort();

    let addrs: Vec<_> = addrs
        .iter()
        .map(|(a, n)| [&a.to_bytes(), b"=".as_slice(), n.as_bytes()].concat())
        .collect();
    let hosts: Vec<_> = hosts
        .iter()
        .map(|(h, a)| [quote(h).as_bytes(), b"=".as_slice(), a].concat())
        .collect();

    [addrs.join(&b','), hosts.join(&b',')].join(&b'|')
}

/// A reader that fails.
struct Fail;

impl Read for Fail {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("reading error"))
    }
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
    let res = if a[1] == b"fail" {
        parse(&mut recs, data.chain(Fail))
    } else {
        parse_named(&mut recs, &src, data)
    };
    let err = match res {
        Ok(()) => "<nil>".to_owned(),
        Err(e) => quote(e.to_string()),
    };
    let recs: Vec<_> = recs.iter().map(record_text).collect();

    Ok([err.into_bytes(), recs.join(&b',')].join(&b'|'))
}

fn paths_op(_: &[Vec<u8>]) -> Outcome {
    Ok(quote_slice(default_hosts_paths()).into_bytes())
}

fn random_line(rng: &mut Rng) -> Vec<u8> {
    rng.mutate(LINES, TOKENS)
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
        rng.pick(&["parse", "storage", "fail"]).as_bytes().to_vec(),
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
