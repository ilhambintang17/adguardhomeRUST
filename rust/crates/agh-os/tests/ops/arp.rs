//! The ARP tables.

use std::fmt::Write as _;
use std::sync::Arc;

use agh_base::Error;
use agh_base::quote::quote;
use agh_os::arpdb::{Arp as _, SystemArp};
use agh_os::exec::{Command, CommandRunner, ExitError, Finished, RunFuture};
use agh_os::log::{Format, Level};

use super::log::{new_logger, without_numbers};
use super::{TempDir, int, ok};
use crate::common::{Args, Op, Outcome, Rng};

pub fn ops() -> Vec<Op> {
    vec![Op {
        name: "arp",
        run: query,
        random: |rng| Some(random_args(rng)),
    }]
}

const FILE: &[&str] = &[
    "IP address       HW type     Flags       HW address            Mask     Device\n\
     192.0.2.1        0x1         0x2         ab:cd:ef:ab:cd:ef     *        wan\n\
     2001:db8::1      0x1         0x0         ef:cd:ab:ef:cd:ab     *        br-lan\n\
     0.0.0.0          0x0         0x0         00:00:00:00:00:00     *        unspec\n",
    "\n",
    "",
];

const ARP: &[&str] = &[
    "host.example (192.0.2.1) at ab:cd:ef:ab:cd:ef [ether] on en0\n\
     ? (2001:db8::1) at ef:cd:ab:ef:cd:ab on em0 expires in 100 seconds [ethernet]\n\
     bad_name (192.0.2.256) at ab:cd:ef:ab:cd:12 on ek0\n",
    "IP address HW type Flags HW address Mask Device\n192.0.2.2 0x1 0x2 ab:cd:ef:ab:cd:ef * wan",
    "a ( at 1\nb () at 2\nc 1 at 3\n",
    "",
];

const IP: &[&str] = &[
    "192.0.2.3 dev enp0s3 lladdr ab:cd:ef:ab:cd:ef DELAY\n\
     fe80::1 dev enp0s3 lladdr ef:cd:ab:ef:cd:ab router STALE\n\
     192.0.2.4 dev enp0s3 FAILED\n",
    "",
];

const TOKENS: &[&str] = &[
    " ",
    "  ",
    "\n",
    "\t",
    "(",
    ")",
    "192.0.2.1",
    "0.0.0.0",
    "::",
    "::ffff:1.2.3.4",
    "fe80::1%eth0",
    "ab:cd:ef:ab:cd:ef",
    "ab-cd-ef-ab-cd-ef",
    "abcd.efab.cdef",
    "0:1:2:3:4:5",
    "02:00:5e:10:00:00:00:01",
    "host",
    "-",
    "_",
    "xn--",
    "é",
    ".",
    "\"",
    "=",
];

fn random_args(rng: &mut Rng) -> Args {
    let code = |rng: &mut Rng| -> Vec<u8> { rng.pick(&["0", "0", "0", "1", "127"]).into() };
    let release = rng.pick(&[
        "etc/os-release",
        "usr/lib/os-release",
        "etc/openwrt_release",
        "etc/",
    ]);
    let mut args: Args = vec![
        release.into(),
        rng.pick(&["NAME=\"OpenWrt\"", "ID=OPENWRT\n", "ID=debian", ""])
            .into(),
        rng.pick(&["true", "false"]).into(),
        rng.mutate(FILE, TOKENS),
        rng.mutate(ARP, TOKENS),
        code(rng),
        rng.mutate(IP, TOKENS),
        code(rng),
    ];
    if rng.chance(50) {
        let i = [3, 4, 6][rng.below(3)];
        let at = rng.below(args[i].len() + 1);
        args[i].splice(at..at, std::iter::repeat_n(b'x', 65_536));
    }

    args
}

struct Runner {
    arp: (Vec<u8>, i64),
    ip: (Vec<u8>, i64),
}

impl CommandRunner for Runner {
    fn run<'a>(&'a self, cmd: &'a Command) -> RunFuture<'a> {
        let (stdout, code) = match (&*cmd.path, &*cmd.args.join(" ")) {
            ("arp", "-a -n") => &self.arp,
            ("ip", "neigh") => &self.ip,
            _ => panic!("bad command {cmd:?}"),
        };
        let result = match code {
            0 => Ok(()),
            code => Err(Error::new(ExitError::Code(*code as i32)).context("running")),
        };

        Box::pin(std::future::ready(Finished {
            result,
            stdout: stdout.clone(),
            stderr: vec![],
        }))
    }
}

fn query(a: &[Vec<u8>]) -> Outcome {
    let dir = TempDir::new();
    dir.write_tree(&a[..2]);
    if a[2] == b"true" {
        dir.write_tree(&[b"proc/net/arp".to_vec(), a[3].clone()]);
    }

    let runner = Runner {
        arp: (a[4].clone(), int(&a[5])),
        ip: (a[6].clone(), int(&a[7])),
    };
    let (l, buf) = new_logger(Level::Debug, Format::AdGuard);
    let arp = SystemArp::with_root(l, Arc::new(runner), &dir.0);
    let res = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(arp.table());
    drop(arp);

    let mut out = String::new();
    let err = match res {
        Ok(neighbors) => {
            for n in neighbors {
                writeln!(out, "{} {} {}", quote(&n.name), n.ip, n.mac).unwrap();
            }

            "<nil>".to_owned()
        }
        Err(err) => err.to_string(),
    };

    ok(dir.hide(&format!("{out}{err}\n{}", without_numbers(&buf.text()))))
}
