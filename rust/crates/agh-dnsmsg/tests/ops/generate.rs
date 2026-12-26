//! Random messages that are mostly well formed, so that the data of every type
//! is reached, with broken lengths, pointers, and bytes now and then.

use crate::common::Rng;

fn byte(rng: &mut Rng) -> u8 {
    match rng.below(4) {
        0 => rng.u64() as u8,
        1 => *[0, 1, 2, 4, 16, 32, 0x7f, 0x80, 0xc0, 0xff]
            .get(rng.below(10))
            .unwrap(),
        2 => *br#"ab.\ "';@()0129,="#.get(rng.below(17)).unwrap(),
        _ => b'a' + rng.below(26) as u8,
    }
}

fn bytes(rng: &mut Rng, max: usize) -> Vec<u8> {
    let n = rng.below(max + 1);

    (0..n).map(|_| byte(rng)).collect()
}

fn put16(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&(v as u16).to_be_bytes());
}

/// A name in wire form, often ending in a pointer to an earlier place.
fn name(rng: &mut Rng, out: &mut Vec<u8>) {
    let labels = if rng.chance(40) { 8 } else { rng.below(4) };
    for _ in 0..labels {
        let mut label = if rng.chance(30) {
            (0..63).map(|_| byte(rng)).collect()
        } else if rng.chance(2) {
            rng.pick(&["example", "org", "com", "www", "a"])
                .as_bytes()
                .to_vec()
        } else {
            bytes(rng, 6)
        };
        label.truncate(63);
        if label.is_empty() {
            label.push(byte(rng));
        }
        out.push(label.len() as u8);
        out.extend(label);
    }
    if out.len() > 12 && rng.chance(3) {
        let to = if rng.chance(20) {
            rng.below(out.len() + 4)
        } else {
            12
        };
        put16(out, 0xc000 | to);
    } else if !rng.chance(60) {
        out.push(0);
    }
}

fn string(rng: &mut Rng, out: &mut Vec<u8>) {
    let s = bytes(rng, 8);
    out.push(if rng.chance(30) {
        byte(rng)
    } else {
        s.len() as u8
    });
    out.extend(s);
}

fn bitmap(rng: &mut Rng, out: &mut Vec<u8>) {
    let mut window = 0;
    for _ in 0..rng.below(3) {
        out.push(window);
        let len = if rng.chance(20) {
            rng.below(40)
        } else {
            1 + rng.below(6)
        };
        out.push(len as u8);
        out.extend((0..len).map(|_| byte(rng)));
        window = if rng.chance(10) {
            byte(rng)
        } else {
            window.wrapping_add(1 + rng.below(100) as u8)
        };
    }
}

fn address(rng: &mut Rng, out: &mut Vec<u8>, len: usize) {
    if len == 16 && rng.chance(4) {
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 1, 2, 3, 4]);
    } else if len == 16 && rng.chance(2) {
        for _ in 0..8 {
            put16(out, [0, 0, 1, 0xabcd][rng.below(4)]);
        }
    } else {
        out.extend((0..len).map(|_| byte(rng)));
    }
}

fn option(rng: &mut Rng, out: &mut Vec<u8>) {
    let code = if rng.chance(8) {
        rng.below(65536)
    } else {
        rng.below(21)
    };
    let mut v = vec![];
    match code {
        8 => {
            let family = rng.below(4);
            put16(&mut v, family);
            let bits = if family == 2 { 129 } else { 33 };
            let bits = if rng.chance(10) { 256 } else { bits };
            v.push(if family == 0 && !rng.chance(4) {
                0
            } else {
                rng.below(bits) as u8
            });
            v.push(rng.below(bits) as u8);
            v.extend(bytes(rng, 17));
        }
        18 => name(rng, &mut v),
        _ => {
            v = if rng.chance(2) {
                let n = [0, 1, 2, 4, 8, 18][rng.below(6)];
                (0..n).map(|_| byte(rng)).collect()
            } else {
                bytes(rng, 24)
            };
        }
    }
    put16(out, code);
    put16(
        out,
        if rng.chance(30) {
            rng.below(40)
        } else {
            v.len()
        },
    );
    out.extend(v);
}

fn param(rng: &mut Rng, out: &mut Vec<u8>, key: usize) {
    let mut v = vec![];
    match key {
        1 => {
            for _ in 0..rng.below(3) {
                string(rng, &mut v);
            }
        }
        0 | 3 => v.extend((0..2 * rng.below(3)).map(|_| byte(rng))),
        4 => v.extend((0..4 * rng.below(3)).map(|_| byte(rng))),
        6 => {
            for _ in 0..rng.below(3) {
                address(rng, &mut v, 16);
            }
        }
        2 | 8 if !rng.chance(4) => {}
        _ => v = bytes(rng, 12),
    }
    if rng.chance(20) {
        v.push(byte(rng));
    }
    put16(out, key);
    put16(
        out,
        if rng.chance(30) {
            rng.below(40)
        } else {
            v.len()
        },
    );
    out.extend(v);
}

/// The fields of each type: a digit is that many octets, `n` a name, `s` a
/// string, `t` strings, `r` the rest, `L` a length octet and its data later,
/// `b` a type bit map.
const LAYOUTS: &[(usize, &str)] = &[
    (2, "n"),
    (3, "n"),
    (4, "n"),
    (5, "n"),
    (6, "nn44444"),
    (7, "n"),
    (8, "n"),
    (9, "n"),
    (10, "r"),
    (12, "n"),
    (13, "ss"),
    (14, "nn"),
    (15, "2n"),
    (16, "t"),
    (17, "nn"),
    (18, "2n"),
    (19, "s"),
    (20, "ss"),
    (21, "2n"),
    (23, "n"),
    (24, "2114442nr"),
    (25, "211r"),
    (26, "2nn"),
    (27, "sss"),
    (29, "1111444"),
    (30, "nb"),
    (31, "r"),
    (32, "r"),
    (33, "222n"),
    (35, "22sssn"),
    (36, "2n"),
    (37, "221r"),
    (39, "n"),
    (43, "211r"),
    (44, "11r"),
    (46, "2114442nr"),
    (47, "nb"),
    (48, "211r"),
    (49, "r"),
    (51, "112L"),
    (52, "111r"),
    (53, "111r"),
    (56, "t"),
    (57, "211r"),
    (58, "nn"),
    (59, "211r"),
    (60, "211r"),
    (61, "r"),
    (62, "42b"),
    (63, "411r"),
    (99, "t"),
    (100, "s"),
    (101, "4"),
    (102, "4"),
    (104, "28"),
    (105, "2i"),
    (106, "28"),
    (107, "2n"),
    (108, "6"),
    (109, "8"),
    (128, ""),
    (249, "n4422L"),
    (250, "n62"),
    (255, ""),
    (256, "22r"),
    (257, "1sr"),
    (258, "t"),
    (261, "t"),
    (32768, "211r"),
    (32769, "211r"),
];

fn sized(rng: &mut Rng, out: &mut Vec<u8>, width: usize) {
    let data = bytes(rng, 24);
    let len = if rng.chance(20) {
        rng.below(40)
    } else {
        data.len()
    };
    if width == 2 {
        put16(out, len);
    } else {
        out.push(len as u8);
    }
    out.extend(data);
}

fn data(rng: &mut Rng, t: usize, out: &mut Vec<u8>) {
    match t {
        1 => address(rng, out, 4),
        28 => address(rng, out, 16),
        41 => {
            for _ in 0..rng.below(4) {
                option(rng, out);
            }
        }
        42 => {
            for _ in 0..rng.below(3) {
                let family = if rng.chance(20) { 3 } else { 1 + rng.below(2) };
                let size = if family == 1 { 4 } else { 16 };
                let n = rng.below(size + 1);
                put16(out, family);
                out.push(rng.below(size * 8 + 2) as u8);
                out.push(if rng.chance(10) {
                    byte(rng)
                } else {
                    n as u8 | (rng.below(2) as u8) << 7
                });
                if family == 2 && n == 16 {
                    address(rng, out, 16);
                } else {
                    out.extend((0..n).map(|_| byte(rng)));
                }
            }
        }
        45 | 260 => {
            out.push(byte(rng));
            let mut gateway = rng.below(5) as u8;
            if t == 260 && rng.chance(4) {
                gateway |= 0x80;
            }
            out.push(gateway);
            if t == 45 {
                out.push(byte(rng));
            }
            match gateway {
                1 => address(rng, out, 4),
                2 => address(rng, out, 16),
                3 => name(rng, out),
                _ => {}
            }
            if t == 45 {
                out.extend(bytes(rng, 12));
            }
        }
        50 => {
            out.extend([byte(rng), byte(rng)]);
            put16(out, rng.below(300));
            sized(rng, out, 1);
            sized(rng, out, 1);
            bitmap(rng, out);
        }
        55 => {
            let (hit, key) = (bytes(rng, 16), bytes(rng, 16));
            out.push(hit.len() as u8 + u8::from(rng.chance(20)));
            out.push(byte(rng));
            put16(out, key.len() + usize::from(rng.chance(20)));
            out.extend(hit);
            out.extend(key);
            for _ in 0..rng.below(3) {
                name(rng, out);
            }
        }
        64 | 65 => {
            put16(out, rng.below(4));
            name(rng, out);
            let mut key = rng.below(3);
            for _ in 0..rng.below(5) {
                param(rng, out, key);
                key = if rng.chance(20) {
                    [0, 9, 667, 65535][rng.below(4)]
                } else {
                    key + 1 + rng.below(3)
                };
            }
        }
        _ => {
            let Some(&(_, layout)) = LAYOUTS.iter().find(|l| l.0 == t) else {
                out.extend(bytes(rng, 20));
                return;
            };
            for field in layout.chars() {
                match field {
                    '1'..='8' => {
                        let n = field as usize - '0' as usize;
                        out.extend((0..n).map(|_| byte(rng)));
                    }
                    'i' => address(rng, out, 4),
                    'n' => name(rng, out),
                    's' => string(rng, out),
                    't' => {
                        for _ in 0..rng.below(4) {
                            string(rng, out);
                        }
                    }
                    'r' => out.extend(bytes(rng, 60)),
                    'b' => bitmap(rng, out),
                    _ => sized(rng, out, if t == 51 { 1 } else { 2 }),
                }
            }
            // The last two fields of TKEY and TSIG.
            if t == 249 || t == 250 {
                if t == 250 {
                    sized(rng, out, 2);
                    out.extend([0, 1, 0, 0]);
                }
                sized(rng, out, 2);
            }
        }
    }
}

const COMMON: &[usize] = &[1, 28, 5, 12, 2, 6, 15, 16, 33, 64, 65, 41];

fn record(rng: &mut Rng, out: &mut Vec<u8>) {
    let t = match rng.below(20) {
        0 => rng.below(65536),
        1 => rng.below(270),
        2..=7 => COMMON[rng.below(COMMON.len())],
        8..=10 => [42, 45, 50, 55, 260, 250, 249][rng.below(7)],
        _ => LAYOUTS[rng.below(LAYOUTS.len())].0,
    };
    if t == 41 && !rng.chance(4) {
        out.push(0);
    } else {
        name(rng, out);
    }
    put16(out, t);
    put16(
        out,
        if t == 41 || rng.chance(6) {
            rng.below(65536)
        } else {
            1
        },
    );
    let ttl = if rng.chance(2) {
        rng.below(4000) as u32
    } else {
        rng.u64() as u32
    };
    out.extend_from_slice(&ttl.to_be_bytes());
    let at = out.len();
    put16(out, 0);
    if !rng.chance(25) {
        data(rng, t, out);
    }
    // Data that ends early.
    if rng.chance(12) && out.len() > at + 2 {
        let keep = at + 2 + rng.below(out.len() - at - 2);
        out.truncate(keep);
    }
    let mut len = out.len() - at - 2;
    if rng.chance(40) {
        len = (len + rng.below(5)).saturating_sub(2);
    }
    out[at..at + 2].copy_from_slice(&(len as u16).to_be_bytes());
}

pub fn message(rng: &mut Rng) -> Vec<u8> {
    let mut out = vec![];
    put16(&mut out, rng.below(65536));
    put16(&mut out, rng.below(65536));
    let counts = [
        if rng.chance(10) { rng.below(3) } else { 1 },
        rng.below(4),
        rng.below(2),
        rng.below(3),
    ];
    // Many answers make truncation matter.
    let many = rng.chance(30);
    for (i, &n) in counts.iter().enumerate() {
        let n = if many && i == 1 { 40 } else { n };
        put16(&mut out, if rng.chance(40) { n + 1 } else { n });
    }
    for _ in 0..counts[0] {
        name(rng, &mut out);
        put16(&mut out, rng.below(70));
        put16(&mut out, if rng.chance(6) { rng.below(65536) } else { 1 });
    }
    let records = if many { 40 } else { counts[1] } + counts[2] + counts[3];
    // In half of the messages the records that cannot be read are left out, so
    // that whole messages are compared too.  A count that is too high is fine.
    let clean = rng.chance(2);
    for _ in 0..records {
        let before = out.len();
        record(rng, &mut out);
        if clean && agh_dnsmsg::Msg::unpack(&out).is_err() {
            out.truncate(before);
        }
    }
    if rng.chance(10) {
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(out.len());
            match rng.below(3) {
                0 => out[at] = byte(rng),
                1 => out.truncate(at + 1),
                _ => out.insert(at, byte(rng)),
            }
        }
    }

    out
}

/// A name as text, with escapes that may be broken.
pub fn presentation_name(rng: &mut Rng) -> Vec<u8> {
    const TOKENS: &[&str] = &[
        ".",
        ".",
        ".",
        "a",
        "b",
        "example",
        "org",
        "\\",
        "\\\\",
        "\\.",
        "\\0",
        "\\06",
        "\\065",
        "\\046",
        "\\999",
        "1",
        "2",
        " ",
        "\"",
        ";",
        "@",
        "é",
        "ſ",
        "",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ];
    let mut s = vec![];
    for _ in 0..rng.below(12) {
        if rng.chance(30) {
            s.push(rng.u64() as u8);
        } else {
            s.extend_from_slice(rng.pick(TOKENS).as_bytes());
        }
    }
    if rng.chance(2) && !s.ends_with(b".") {
        s.push(b'.');
    }

    s
}

/// The text of a string, with escapes that may be broken.
pub fn escaped_text(rng: &mut Rng) -> Vec<u8> {
    let mut s = presentation_name(rng);
    if rng.chance(20) {
        let n = 250 + rng.below(20);
        s.resize(n, b'x');
        s.extend(presentation_name(rng));
    }
    if rng.chance(40) {
        s.resize(1000 + rng.below(100), b'y');
    }

    s
}
