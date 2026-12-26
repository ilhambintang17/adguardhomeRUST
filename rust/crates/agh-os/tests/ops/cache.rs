//! Scripts for the caches.

use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use agh_base::quote::quote;
use agh_os::cache::{ByteCache, ByteCacheConfig, LruCache};

use super::{int, ok, text};
use crate::common::{Args, Op, Outcome, Rng};

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "byte_cache",
            run: byte_cache,
            random: |rng| {
                let max_size = rng.pick(&["0", "20", "40", "100"]);
                let max_element = match max_size {
                    "0" => rng.pick(&["0", "7"]),
                    _ => rng.pick(&["0", "7", "20"]),
                };
                let max_count = rng.pick(&["0", "1", "3", "5"]);
                let mut args: Args = [max_size, max_element, max_count].map(Vec::from).into();
                push_script(
                    rng,
                    &mut args,
                    &["set", "set", "set", "get", "get", "get", "del", "clear"],
                );

                Some(args)
            },
        },
        Op {
            name: "lru_cache",
            run: lru_cache,
            random: |rng| {
                let mut args = vec![rng.pick(&["1", "2", "4"]).into()];
                push_script(
                    rng,
                    &mut args,
                    &["set", "set", "set_long", "set_expired", "get", "get", "has"],
                );

                Some(args)
            },
        },
    ]
}

fn push_script(rng: &mut Rng, args: &mut Args, names: &[&str]) {
    for _ in 0..rng.below(40) {
        // Clearing often would leave nothing to compare.
        let name = match rng.pick(names) {
            "clear" if !rng.chance(4) => "get",
            name => name,
        };
        let len = rng.below(16);
        let value = (0..len).map(|_| b'a' + rng.below(26) as u8).collect();

        args.push(name.into());
        args.push(
            rng.pick(&["", "a", "b", "cc", "dddd", "eeeeeeee", "f", "g"])
                .into(),
        );
        args.push(value);
    }
}

fn byte_cache(a: &[Vec<u8>]) -> Outcome {
    let c = ByteCache::new(&ByteCacheConfig {
        max_size: int(&a[0]) as u64,
        max_element_size: int(&a[1]) as u64,
        max_count: int(&a[2]) as u64,
    });

    let mut out = String::new();
    for op in a[3..].chunks_exact(3) {
        let (key, val) = (&op[1], &op[2]);
        match text(&op[0]) {
            "set" => c.set(key, val),
            "get" => {
                let got = c.get(key);
                let val = got.as_deref().unwrap_or_default();
                write!(out, "{} {};", quote(val), got.is_some()).unwrap();
            }
            "del" => c.del(key),
            "clear" => c.clear(),
            op => panic!("bad operation {op}"),
        }

        let s = c.stats();
        writeln!(out, "{} {} {} {}", s.size, s.count, s.hit, s.miss).unwrap();
    }

    ok(out)
}

fn lru_cache(a: &[Vec<u8>]) -> Outcome {
    let c = LruCache::new(NonZeroUsize::new(int(&a[0]) as usize).unwrap());

    let mut out = String::new();
    for op in a[1..].chunks_exact(3) {
        let (key, val) = (op[1].clone(), text(&op[2]).to_owned());
        match text(&op[0]) {
            "set" => c.set(key, val),
            "set_long" => c.set_with_ttl(key, val, Duration::from_secs(3600)),
            "set_expired" => {
                c.set_with_ttl(key, val, Duration::ZERO);

                // Make sure that it has expired.
                let start = Instant::now();
                while Instant::now() <= start {}
            }
            "get" => match c.get(&key) {
                Some(val) => writeln!(out, "{val} <nil>").unwrap(),
                None => writeln!(out, "<nil> Key not found.").unwrap(),
            },
            "has" => writeln!(out, "{}", c.has(&key)).unwrap(),
            op => panic!("bad operation {op}"),
        }
    }

    ok(out)
}
