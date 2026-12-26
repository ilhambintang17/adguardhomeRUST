use agh_base::bytestring::{decode_rune, lossy};
use agh_base::duration::{DayDuration, Duration};
use agh_base::{lower, quote, strconv};

use super::{arg, int, join, outcome, random_int};
use crate::common::{Op, Rng};

const NUMBERS: &[&str] = &[
    "0",
    "1",
    "-1",
    "+5",
    "255",
    "256",
    "65535",
    "65536",
    "4294967296",
    "0x1F",
    "0b101",
    "0o17",
    "017",
    "1_000",
    "0x_1",
    "9223372036854775807",
    "9223372036854775808",
    "18446744073709551615",
    "18446744073709551616",
    "00012",
    "zz",
];
const NUMBER_TOKENS: &[&str] = &[
    "0", "1", "7", "9", "a", "f", "x", "_", "-", "+", "0x", "0b", "0o", " ", "Z",
];
const FLOATS: &[&str] = &[
    "0",
    "1",
    "1.5",
    "-0",
    ".5",
    "5.",
    "1e10",
    "1E-10",
    "1e400",
    "-1e400",
    "1e-400",
    "5e-324",
    "2.2250738585072014e-308",
    "1.7976931348623157e308",
    "1.7976931348623159e308",
    "3.4028236e38",
    "123456789012345678901234567890",
    "inf",
    "+Inf",
    "-infinity",
    "nan",
    "NaN",
    "0x1p-2",
    "0x1.8p1",
    "0x.8p0",
    "0x1.fffffffffffff8p0",
    "0x1p-1074",
    "0x1p-1075",
    "0x1.8p-1074",
    "0x1p1023",
    "0x1p1024",
    "0x1.fffffep127",
    "0x1.ffffffp127",
    "0x1p-149",
    "0x1p-150",
    "0x123456789abcdef01p0",
    "1_23.50_0_0e+1_2",
    "0x_1_2.3_4_5p+1_2",
    "9007199254740993",
];
const FLOAT_TOKENS: &[&str] = &[
    "0", "1", "9", ".", "e", "E", "p", "_", "-", "+", "0x", "f", "00000", "i", "n",
];
const DURATIONS: &[&str] = &[
    "0",
    "-0",
    "1s",
    "1m0s",
    "1.5h",
    "-1.5h",
    "+300ms",
    "2h45m",
    "1d",
    "1.5d",
    "-1d12h",
    "1ns1us1µs1μs1ms1s1m1h",
    "9223372036854775807ns",
    "9223372036854775808ns",
    "-9223372036854775808ns",
    "2562047h47m16.854775807s",
    "0.9s",
    "0.100000000000000000000h",
    "0.830103483285477580700h",
    "10d15h",
    "106751d",
    "106752d",
    "1.d",
    ".d",
    "dhsms",
    "-9223372036854775808ns9223372036854775808ns",
    "0.3333333333333333333h",
];
const DURATION_TOKENS: &[&str] = &[
    "0", "1", "9", "24", ".", "d", "h", "m", "s", "ms", "us", "µs", "μs", "ns", "-", "+", " ",
    "\"", "\\",
];
const WORDS: &[&str] = &[
    "Example.ORG",
    "ΣΑΣ",
    "σας",
    "İstanbul",
    "ı",
    "ſtraße",
    "STRASSE",
    "KELVIN",
    "\u{212a}elvin",
    "Ǆǅǆ",
    "ÅÅ",
    "ẞß",
    "ᲀВв",
    "ꭰᏠ",
    "ΐΐ",
    "ﬅﬆ",
];

fn random_words(rng: &mut Rng) -> Vec<u8> {
    if rng.chance(2) {
        rng.text()
    } else {
        rng.mutate(
            WORDS,
            &[
                "k", "K", "s", "S", "ſ", "\u{212a}", "σ", "ς", "Σ", "a", "A", "é", "É", "1",
            ],
        )
    }
}

fn random_base(rng: &mut Rng) -> Vec<u8> {
    arg([0, 10, 10, 16, 2, 8, 36, 1, 37][rng.below(9)])
}

fn random_bits(rng: &mut Rng) -> Vec<u8> {
    arg([0, 8, 16, 32, 64, 65, 7][rng.below(7)])
}

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "quote",
            run: |a| Ok(quote::quote(&a[0]).into_bytes()),
            random: |r| vec![r.text()],
        },
        Op {
            name: "quote_slice",
            run: |a| Ok(quote::quote_slice(a).into_bytes()),
            random: |r| (0..r.below(4)).map(|_| r.text()).collect(),
        },
        Op {
            name: "quote_rune",
            run: |a| Ok(quote::quote_rune(decode_rune(&a[0]).0).into_bytes()),
            random: |r| vec![arg(r.rune())],
        },
        Op {
            name: "runes",
            run: |a| Ok(lossy(&a[0]).into_owned().into_bytes()),
            random: |r| vec![r.text()],
        },
        Op {
            name: "parse_uint",
            run: |a| {
                outcome(
                    strconv::parse_uint(&a[0], int(&a[1]) as u32, int(&a[2]) as u32),
                    |n| join!(n),
                )
            },
            random: |r| {
                vec![
                    r.mutate(NUMBERS, NUMBER_TOKENS),
                    random_base(r),
                    random_bits(r),
                ]
            },
        },
        Op {
            name: "parse_int",
            run: |a| {
                outcome(
                    strconv::parse_int(&a[0], int(&a[1]) as u32, int(&a[2]) as u32),
                    |n| join!(n),
                )
            },
            random: |r| {
                vec![
                    r.mutate(NUMBERS, NUMBER_TOKENS),
                    random_base(r),
                    random_bits(r),
                ]
            },
        },
        Op {
            name: "atoi",
            run: |a| outcome(strconv::atoi(&a[0]), |n| join!(n)),
            random: |r| vec![r.mutate(NUMBERS, NUMBER_TOKENS)],
        },
        Op {
            name: "parse_bool",
            run: |a| outcome(strconv::parse_bool(&a[0]), |n| join!(n)),
            random: |r| {
                let s = [
                    "1", "t", "T", "TRUE", "true", "True", "0", "f", "F", "FALSE", "false",
                    "False", "tRUE", "",
                ];

                vec![arg(r.pick(&s))]
            },
        },
        Op {
            name: "parse_float",
            run: |a| {
                let parse = if a[1] == b"32" {
                    strconv::parse_float32(&a[0])
                } else {
                    strconv::parse_float(&a[0])
                };

                outcome(parse, |f| {
                    if f.is_nan() {
                        join!("NaN")
                    } else {
                        join!(f.to_bits())
                    }
                })
            },
            random: |r| {
                // Go stops counting an exponent at 10000, which shows with a
                // mantissa that is long enough to make up for it.
                if r.chance(3000) {
                    let zeros = [9_990, 70_000, 100_000][r.below(3)];
                    let exp = [zeros + 1, 10_000, 99_999, 100_000, 1_000_000][r.below(5)];
                    let sign = if r.chance(2) { "-" } else { "" };
                    let text = format!("{sign}0.{}1e{exp}", "0".repeat(zeros));

                    return vec![arg(text), arg(r.pick(&["32", "64"]))];
                }

                let s = match r.below(4) {
                    0 => arg(f64::from_bits(r.u64())),
                    1 => arg(format!("{:e}", f64::from_bits(r.u64()))),
                    _ => r.mutate(FLOATS, FLOAT_TOKENS),
                };

                vec![s, arg(r.pick(&["32", "64"]))]
            },
        },
        Op {
            name: "format_float",
            run: |a| {
                let f = f64::from_bits(std::str::from_utf8(&a[0]).unwrap().parse().unwrap());
                let prec = int(&a[1]) as usize;

                Ok(join!(
                    strconv::format_float(f),
                    strconv::format_float_prec(f, prec),
                    strconv::Float(f),
                ))
            },
            random: |r| {
                let f = match r.below(5) {
                    0 => f64::from_bits(r.u64()),
                    1 => r.number() as f64,
                    2 => r.number() as f64 / 1e6,
                    3 => (r.u64() >> r.below(12)) as f64 * 1024.0,
                    // Ties of rounding.
                    _ => r.below(100_000) as f64 / 16.0,
                };

                vec![arg(f.to_bits()), arg(r.below(6))]
            },
        },
        Op {
            name: "duration",
            run: |a| outcome(Duration::parse(&a[0]), |d| join!(d.0)),
            random: |r| vec![r.mutate(DURATIONS, DURATION_TOKENS)],
        },
        Op {
            name: "day_duration",
            run: |a| outcome(DayDuration::parse(&a[0]), |d| join!(d.0.0)),
            random: |r| vec![r.mutate(DURATIONS, DURATION_TOKENS)],
        },
        Op {
            name: "duration_string",
            run: |a| {
                let d = Duration(int(&a[0]));

                Ok(join!(
                    d,
                    DayDuration(d),
                    d.seconds().to_bits(),
                    d.minutes().to_bits(),
                    d.hours().to_bits(),
                    d.milliseconds(),
                    d.microseconds(),
                    d.truncate(Duration::MINUTE).0,
                ))
            },
            random: |r| {
                let unit = [
                    1,
                    1_000,
                    1_000_000,
                    1_000_000_000,
                    60_000_000_000,
                    3_600_000_000_000,
                ][r.below(6)];

                vec![arg(random_int(r) / unit * unit)]
            },
        },
        Op {
            name: "to_lower",
            run: |a| {
                let got = lower::to_lower_bytes(&a[0]).into_owned();
                if let Ok(s) = std::str::from_utf8(&a[0]) {
                    assert_eq!(lower::to_lower(s).as_bytes(), got);
                }

                Ok(got)
            },
            random: |r| vec![random_words(r)],
        },
        Op {
            name: "to_upper",
            run: |a| Ok(lower::to_upper(&lossy(&a[0])).into_owned().into_bytes()),
            random: |r| vec![random_words(r)],
        },
        Op {
            name: "equal_fold",
            run: |a| Ok(join!(lower::equal_fold(&a[0], &a[1]))),
            random: |r| {
                let a = random_words(r);
                let mut b = match r.below(4) {
                    0 => random_words(r),
                    1 => lower::to_upper(&lossy(&a)).into_owned().into_bytes(),
                    2 => lower::to_lower(&lossy(&a)).into_owned().into_bytes(),
                    _ => lossy(&a)
                        .chars()
                        .map(lower::simple_fold)
                        .collect::<String>()
                        .into_bytes(),
                };
                if r.chance(8) {
                    b.pop();
                }

                vec![a, b]
            },
        },
    ]
}
