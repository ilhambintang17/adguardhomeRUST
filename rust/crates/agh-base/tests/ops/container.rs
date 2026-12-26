use agh_base::container::{MapSet, RingBuffer, SortedSliceSet, map_set_to_string};
use agh_base::quote::{join_slice, quote_slice};

use super::arg;
use crate::common::{Args, Op, Outcome, Rng};

const VALUES: &[&str] = &["", "a", "b", "c", "A", "10", "2", "é", "x y", "a:b"];

fn text(a: &[u8]) -> &str {
    std::str::from_utf8(a).unwrap()
}

/// The values of a comma-separated list; an empty text is no values.
fn list(s: &str) -> impl Iterator<Item = String> {
    s.split(',')
        .filter(move |_| !s.is_empty())
        .map(str::to_owned)
}

fn limit(arg: &str) -> usize {
    arg.parse().unwrap_or(0)
}

fn mapset_op(a: &[Vec<u8>]) -> Outcome {
    let mut set = MapSet::<String>::new();
    let mut out = vec![];
    for cmd in a {
        let (op, arg) = text(cmd).split_once(':').unwrap_or((text(cmd), ""));
        match op {
            "add" => set.add(arg.to_owned()),
            "del" => set.delete(arg),
            "has" => out.push(set.has(arg).to_string()),
            "clr" => set.clear(),
            "len" => out.push(set.len().to_string()),
            "eq" => out.push((set == list(arg).collect()).to_string()),
            "clone_add" => {
                let mut clone = set.clone();
                clone.add(arg.to_owned());
                out.push(map_set_to_string(Some(&clone)));
            }
            "intersect" => set.intersect_with(&list(arg).collect()),
            "intersects" => out.push(set.intersects(&list(arg).collect()).to_string()),
            "vals" => {
                let mut vals = set.values();
                vals.sort();
                out.push(quote_slice(&vals));
            }
            "range" => {
                let mut n = 0;
                set.range(|_| {
                    n += 1;
                    n < limit(arg)
                });
                out.push(n.to_string());
            }
            _ => out.push(set.to_go_string()),
        }
    }
    out.push(set.to_go_string());

    Ok(out.join("|").into_bytes())
}

fn sorted_op(a: &[Vec<u8>]) -> Outcome {
    let mut set: SortedSliceSet<String> = list(text(&a[0])).collect();
    let mut out = vec![];
    for cmd in &a[1..] {
        let (op, arg) = text(cmd).split_once(':').unwrap_or((text(cmd), ""));
        match op {
            "add" => set.add(arg.to_owned()),
            "del" => set.delete(&arg.to_owned()),
            "has" => out.push(set.has(&arg.to_owned()).to_string()),
            "clr" => set.clear(),
            "len" => out.push(set.len().to_string()),
            "eq" => out.push((set == list(arg).collect()).to_string()),
            "clone_add" => {
                let mut clone = set.clone();
                clone.add(arg.to_owned());
                out.push(clone.to_string());
            }
            "intersects" => out.push(set.intersects(&list(arg).collect()).to_string()),
            "vals" => out.push(quote_slice(set.values())),
            _ => {
                let mut got: Vec<String> = vec![];
                set.range(|v| {
                    if got.len() >= limit(arg) {
                        return false;
                    }
                    got.push(v.clone());
                    true
                });
                out.push(quote_slice(&got));
            }
        }
    }
    out.push(set.to_string());

    Ok(out.join("|").into_bytes())
}

fn ring_op(a: &[Vec<u8>]) -> Outcome {
    let mut ring = RingBuffer::<i64>::new(text(&a[0]).parse().unwrap());
    let mut out = vec![];
    for cmd in &a[1..] {
        let (op, arg) = text(cmd).split_once(':').unwrap_or((text(cmd), ""));
        match op {
            "push" => ring.push(arg.parse().unwrap_or(0)),
            "clr" => ring.clear(),
            "len" => out.push(ring.len().to_string()),
            _ => {
                let mut got = vec![];
                let take = |&v: &i64| {
                    if got.len() >= limit(arg) {
                        return false;
                    }
                    got.push(v);
                    true
                };
                if op == "range" {
                    ring.range(take);
                } else {
                    ring.reverse_range(take);
                }
                out.push(join_slice(got));
            }
        }
    }

    Ok(out.join("|").into_bytes())
}

fn value(rng: &mut Rng) -> &'static str {
    rng.pick(VALUES)
}

fn values(rng: &mut Rng) -> String {
    let items: Vec<_> = (0..rng.below(4)).map(|_| value(rng)).collect();

    items.join(",")
}

fn set_commands(rng: &mut Rng, ops: &[&str]) -> Args {
    (0..rng.below(16))
        .map(|_| {
            let op = if rng.chance(3) { "add" } else { rng.pick(ops) };
            let arg = match op {
                "eq" | "intersect" | "intersects" => values(rng),
                "range" => rng.below(5).to_string(),
                _ => value(rng).to_owned(),
            };

            format!("{op}:{arg}").into_bytes()
        })
        .collect()
}

fn random_mapset(rng: &mut Rng) -> Args {
    set_commands(
        rng,
        &[
            "add",
            "del",
            "has",
            "clr",
            "len",
            "eq",
            "clone_add",
            "intersect",
            "intersects",
            "vals",
            "range",
            "str",
        ],
    )
}

fn random_sorted(rng: &mut Rng) -> Args {
    let mut args = vec![values(rng).into_bytes()];
    args.extend(set_commands(
        rng,
        &[
            "add",
            "del",
            "has",
            "clr",
            "len",
            "eq",
            "clone_add",
            "intersects",
            "vals",
            "range",
        ],
    ));

    args
}

fn random_ring(rng: &mut Rng) -> Args {
    let mut args = vec![arg(rng.below(6))];
    for i in 0..rng.below(20) {
        let op = if rng.chance(2) {
            "push"
        } else {
            rng.pick(&["push", "clr", "len", "range", "rev"])
        };
        let n = if op == "push" { i } else { rng.below(8) };
        args.push(format!("{op}:{n}").into_bytes());
    }

    args
}

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "container_mapset",
            run: mapset_op,
            random: random_mapset,
        },
        Op {
            name: "container_sorted_slice_set",
            run: sorted_op,
            random: random_sorted,
        },
        Op {
            name: "container_ring_buffer",
            run: ring_op,
            random: random_ring,
        },
    ]
}
