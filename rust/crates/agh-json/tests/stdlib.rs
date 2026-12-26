//! Tests ported from Go standard library `encoding/json`.

use std::collections::BTreeMap;
use std::io::{self, Cursor, Read};

use agh_base::ByteString;
use agh_base::netip::Addr;
use agh_json::structs::eq_fold;
use agh_json::{
    Decoder, Error, GoMap, GoSlice, NullBool, Time, Token, Value, append_indent, append_line,
    json_struct, marshal, unmarshal,
};

#[derive(Default, PartialEq, Debug)]
struct T {
    x: String,
    y: isize,
}

json_struct! {
    decode encode T = "json"."T" {
        x: "X",
        y: "Y",
    }
}

#[derive(Default, PartialEq, Debug)]
struct DoublePtr {
    i: Option<Option<isize>>,
    j: Option<Option<isize>>,
}

json_struct! {
    decode DoublePtr = "json"."DoublePtr" {
        i: "I",
        j: "J",
    }
}

#[derive(Default, PartialEq, Debug)]
struct MapData {
    data: GoMap<String>,
}

json_struct! {
    decode MapData = "json"."mapStringToStringData" {
        data: "data",
    }
}

#[derive(Default, PartialEq, Debug)]
struct P {
    pp: Option<Box<Pp>>,
}

json_struct! {
    decode P = "json"."P" {
        pp: "PP",
    }
}

#[derive(Default, PartialEq, Debug)]
struct Pp {
    t: T,
    ts: GoSlice<T>,
}

json_struct! {
    decode Pp = "json"."PP" {
        t: "T",
        ts: "Ts",
    }
}

#[derive(Default, PartialEq, Debug)]
struct S {
    x: Value,
    y: Value,
    z: Value,
}

json_struct! {
    decode S = "json"."XYZ" {
        x: "X",
        y: "Y",
        z: "Z",
    }
}

#[test]
fn test_unmarshal_basic_and_utf8() {
    let mut b = false;
    unmarshal(b"true", &mut b).unwrap();
    assert!(b);

    let mut i: isize = 0;
    unmarshal(b"1", &mut i).unwrap();
    assert_eq!(i, 1);

    let mut f: f64 = 0.0;
    unmarshal(b"1.2", &mut f).unwrap();
    assert_eq!(f, 1.2);

    let mut f_err: f64 = 0.0;
    let err = unmarshal(b"1e1000", &mut f_err).unwrap_err();
    assert_eq!(
        err.to_string(),
        "json: cannot unmarshal number 1e1000 into Go value of type float64"
    );

    let mut i16v: i16 = 0;
    unmarshal(b"\t -5 \n", &mut i16v).unwrap();
    assert_eq!(i16v, -5);

    for (input, want) in [
        (br#""a\u1234""#.as_slice(), "a\u{1234}"),
        (br#""http:\/\/""#, "http://"),
        (br#""g-clef: \uD834\uDD1E""#, "g-clef: \u{1D11E}"),
        (br#""invalid: \uD834x\uDD1E""#, "invalid: \u{FFFD}x\u{FFFD}"),
        (b"\"hello\xffworld\"", "hello\u{fffd}world"),
        (b"\"hello\xc2\xc2world\"", "hello\u{fffd}\u{fffd}world"),
        (b"\"hello\xc2\xffworld\"", "hello\u{fffd}\u{fffd}world"),
        (br#""hello\ud800world""#, "hello\u{fffd}world"),
    ] {
        let mut s = String::new();
        unmarshal(input, &mut s).unwrap();
        assert_eq!(s, want, "input {:?}", String::from_utf8_lossy(input));
    }

    let mut any = Value::Bool(true);
    unmarshal(b"null", &mut any).unwrap();
    assert_eq!(any, Value::Null);

    // Partial update despite earlier type error.
    let mut t = T::default();
    let err = unmarshal(br#"{"X": [1,2,3], "Y": 4}"#, &mut t).unwrap_err();
    assert_eq!(
        err.to_string(),
        "json: cannot unmarshal array into Go struct field T.X of type string"
    );
    assert_eq!(
        t,
        T {
            x: String::new(),
            y: 4
        }
    );

    // Empty slice vs null slice.
    let mut sl: GoSlice<Value> = GoSlice::NIL;
    unmarshal(b"[]", &mut sl).unwrap();
    assert!(!sl.is_nil());
    assert!(sl.is_empty());
    unmarshal(b"null", &mut sl).unwrap();
    assert!(sl.is_nil());

    // Double pointer nulling.
    let mut dp = DoublePtr {
        i: Some(Some(1)),
        j: Some(Some(2)),
    };
    unmarshal(br#"{"I": 0, "I": null, "J": null}"#, &mut dp).unwrap();
    assert_eq!(dp, DoublePtr { i: None, j: None });

    // Issue 26444: map inside struct error path.
    let mut md = MapData::default();
    let err = unmarshal(br#"{"data":{"test1": "bob", "test2": 123}}"#, &mut md).unwrap_err();
    assert_eq!(
        err.to_string(),
        "json: cannot unmarshal number into Go struct field mapStringToStringData.data.test2 of type string"
    );
    assert_eq!(md.data.0.as_ref().unwrap()["test1"], "bob");
    assert_eq!(md.data.0.as_ref().unwrap()["test2"], "");

    // Issue 22369: nested struct & slice index error paths.
    let mut p = P::default();
    let err = unmarshal(br#"{"PP": {"T": {"Y": "bad-type"}}}"#, &mut p).unwrap_err();
    assert_eq!(
        err.to_string(),
        "json: cannot unmarshal string into Go struct field P.PP.T.Y of type int"
    );

    let mut pp = Pp::default();
    let err = unmarshal(
        br#"{"Ts": [{"Y": 1}, {"Y": 2}, {"Y": "bad-type"}]}"#,
        &mut pp,
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "json: cannot unmarshal string into Go struct field PP.Ts.2.Y of type int"
    );
    assert_eq!(pp.ts.len(), 3);
    assert_eq!(pp.ts[0].y, 1);
    assert_eq!(pp.ts[1].y, 2);
    assert_eq!(pp.ts[2].y, 0);

    // Syntactic errors fail before decoding; semantic errors continue.
    let mut ints: GoSlice<isize> = GoSlice::NIL;
    let err = unmarshal(b"[1,2,true,4,5}", &mut ints).unwrap_err();
    assert_eq!(err.to_string(), "invalid character '}' after array element");
    assert!(ints.is_nil());

    let err = unmarshal(b"[1,2,true,4,5]", &mut ints).unwrap_err();
    assert_eq!(
        err.to_string(),
        "json: cannot unmarshal bool into .2 of type int"
    );
    assert_eq!(&*ints, &[1, 2, 0, 4, 5]);
}

#[test]
fn test_unmarshal_nulls() {
    #[derive(Default)]
    struct NullTest {
        b: bool,
        i: isize,
        i8v: i8,
        i16v: i16,
        i32v: i32,
        i64v: i64,
        u: usize,
        u8v: u8,
        u16v: u16,
        u32v: u32,
        u64v: u64,
        f64v: f64,
        s: String,
        p_bool: Option<bool>,
        map: GoMap<String>,
        slice: GoSlice<String>,
        iface: Value,
        p_time: Option<Time>,
        time: Time,
    }
    json_struct! {
        decode NullTest = "json"."NullTest" {
            b: "Bool",
            i: "Int",
            i8v: "Int8",
            i16v: "Int16",
            i32v: "Int32",
            i64v: "Int64",
            u: "Uint",
            u8v: "Uint8",
            u16v: "Uint16",
            u32v: "Uint32",
            u64v: "Uint64",
            f64v: "Float64",
            s: "String",
            p_bool: "PBool",
            map: "Map",
            slice: "Slice",
            iface: "Interface",
            p_time: "PTime",
            time: "Time",
        }
    }

    let mut nulls = NullTest {
        b: true,
        i: 2,
        i8v: 3,
        i16v: 4,
        i32v: 5,
        i64v: 6,
        u: 7,
        u8v: 8,
        u16v: 9,
        u32v: 10,
        u64v: 11,
        f64v: 13.1,
        s: "14".to_owned(),
        p_bool: Some(false),
        map: GoMap::from(BTreeMap::new()),
        slice: GoSlice::from(vec![]),
        iface: Value::Bool(true),
        p_time: Some(Time::default()),
        time: Time {
            unix: 123_456_789,
            nanos: 0,
            offset: 0,
        },
    };
    let before = nulls.time;

    let data = br#"{
        "Bool": null, "Int": null, "Int8": null, "Int16": null,
        "Int32": null, "Int64": null, "Uint": null, "Uint8": null,
        "Uint16": null, "Uint32": null, "Uint64": null, "Float64": null,
        "String": null, "PBool": null, "Map": null, "Slice": null,
        "Interface": null, "PTime": null, "Time": null
    }"#;
    unmarshal(data, &mut nulls).unwrap();

    assert!(nulls.b);
    assert_eq!(nulls.i, 2);
    assert_eq!(nulls.i8v, 3);
    assert_eq!(nulls.i16v, 4);
    assert_eq!(nulls.i32v, 5);
    assert_eq!(nulls.i64v, 6);
    assert_eq!(nulls.u, 7);
    assert_eq!(nulls.u8v, 8);
    assert_eq!(nulls.u16v, 9);
    assert_eq!(nulls.u32v, 10);
    assert_eq!(nulls.u64v, 11);
    assert_eq!(nulls.f64v, 13.1);
    assert_eq!(nulls.s, "14");
    assert_eq!(nulls.p_bool, None);
    assert!(nulls.map.is_nil());
    assert!(nulls.slice.is_nil());
    assert_eq!(nulls.iface, Value::Null);
    assert_eq!(nulls.p_time, None);
    assert_eq!(nulls.time, before);
}

#[test]
fn test_unmarshal_type_error_and_syntax() {
    let mut s = String::new();
    let err = unmarshal(br#"{"user": "name"}"#, &mut s).unwrap_err();
    assert!(matches!(err, Error::Type(_)));
    assert_eq!(
        err.to_string(),
        "json: cannot unmarshal object into Go value of type string"
    );

    for (input, want) in [
        (b"".as_slice(), "unexpected end of JSON input"),
        (b" \n\r\t", "unexpected end of JSON input"),
        (b"[2, 3", "unexpected end of JSON input"),
        (b"tru", "unexpected end of JSON input"),
        (b"fals", "unexpected end of JSON input"),
        (b"nul", "unexpected end of JSON input"),
        (b"123e", "unexpected end of JSON input"),
        (b"\"hello", "unexpected end of JSON input"),
        (b"[1,2,3", "unexpected end of JSON input"),
        (b"{\"key\":1", "unexpected end of JSON input"),
        (b"{\"key\":1,", "unexpected end of JSON input"),
        (
            br#"{"X": "foo", "Y"}"#,
            "invalid character '}' after object key",
        ),
        (b"[1, 2, 3+]", "invalid character '+' after array element"),
        (
            br#"{"X":12x}"#,
            "invalid character 'x' after object key:value pair",
        ),
        (br#"{"F3": -}"#, "invalid character '}' in numeric literal"),
        (
            b"\x01 42",
            "invalid character '\\x01' looking for beginning of value",
        ),
        (
            b" 42 \x01",
            "invalid character '\\x01' after top-level value",
        ),
    ] {
        let mut x = Value::Null;
        let err = unmarshal(input, &mut x).unwrap_err();
        assert_eq!(err.to_string(), want);
    }
}

#[test]
fn test_unmarshal_max_depth() {
    for (n, should_ok) in [(9_999, true), (10_000, false), (20_000, false)] {
        let arr = format!("{}{}{}", "{\"a\":", "[".repeat(n), "]".repeat(n)) + "}";
        let mut dst: isize = 0;
        let res = unmarshal(arr.as_bytes(), &mut dst);
        if should_ok {
            let err = res.unwrap_err();
            assert!(matches!(err, Error::Type(_)));
            assert_eq!(
                err.to_string(),
                "json: cannot unmarshal object into Go value of type int"
            );
        } else {
            assert_eq!(res.unwrap_err().to_string(), "exceeded max depth");
        }

        let obj = format!("{}{}{}", "{\"a\":", "{\"a\":".repeat(n), "0") + &"}".repeat(n + 1);
        let res = unmarshal(obj.as_bytes(), &mut dst);
        if should_ok {
            let err = res.unwrap_err();
            assert!(matches!(err, Error::Type(_)));
            assert_eq!(
                err.to_string(),
                "json: cannot unmarshal object into Go value of type int"
            );
        } else {
            assert_eq!(res.unwrap_err().to_string(), "exceeded max depth");
        }
    }
}

#[test]
fn test_unmarshal_error_after_multiple_json() {
    for (input, want) in [
        (
            "1 false null :",
            "invalid character ':' looking for beginning of value",
        ),
        (
            "1 [] [,]",
            "invalid character ',' looking for beginning of value",
        ),
        ("1 [] [true:]", "invalid character ':' after array element"),
        (
            "1  {}    {\"x\"=}",
            "invalid character '=' after object key",
        ),
        (
            "falsetruenul#",
            "invalid character '#' in literal null (expecting 'l')",
        ),
    ] {
        let mut dec = Decoder::new(Cursor::new(input));
        let err = loop {
            let mut v = Value::Null;
            if let Err(err) = dec.decode(&mut v) {
                break err;
            }
        };
        assert_eq!(err.to_string(), want, "input {input}");
    }
}

#[test]
fn test_prefilled_and_slice_spare_capacity() {
    let mut s = S {
        x: Value::Number(3.0),
        y: Value::Number(4.0),
        z: Value::Number(1.5),
    };
    unmarshal(br#"{"X": 1, "Y": 2}"#, &mut s).unwrap();
    assert_eq!(s.x, Value::Number(1.0));
    assert_eq!(s.y, Value::Number(2.0));
    assert_eq!(s.z, Value::Number(1.5));

    let mut sl = GoSlice::from(vec![1isize]);
    unmarshal(b"[2]", &mut sl).unwrap();
    assert_eq!(&*sl, &[2]);
    unmarshal(b"[2, 3]", &mut sl).unwrap();
    assert_eq!(&*sl, &[2, 3]);

    // Shorter array keeps cut-off elements in spare capacity across unmarshal and Decoder::decode.
    let mut strs = GoSlice::from(vec!["a".to_owned(), "b".to_owned(), "c".to_owned()]);
    unmarshal(br#"["x"]"#, &mut strs).unwrap();
    assert_eq!(&*strs, &["x"]);
    assert_eq!(
        unmarshal(b"[1, 2, 3]", &mut strs).unwrap_err().to_string(),
        "json: cannot unmarshal number into .0 of type string"
    );
    assert_eq!(&*strs, &["x", "b", "c"]);

    // Empty JSON array discards spare capacity.
    unmarshal(b"[]", &mut strs).unwrap();
    assert!(!strs.is_nil());
    assert!(strs.is_empty());
    assert_eq!(
        unmarshal(b"[1, 2]", &mut strs).unwrap_err().to_string(),
        "json: cannot unmarshal number into .0 of type string"
    );
    assert_eq!(&*strs, &["", ""]);
}

#[test]
fn test_nested_spare_capacity_survives_growth() {
    let mut v: GoSlice<GoSlice<String>> = GoSlice::NIL;
    unmarshal(br#"[["a","b"]]"#, &mut v).unwrap();
    unmarshal(br#"[["x"]]"#, &mut v).unwrap();
    // The outer slice moves to a larger buffer.
    let grow = b"[[null],[null],[null],[null],[null],[null],[null],[null],[null]]";
    unmarshal(grow, &mut v).unwrap();
    unmarshal(b"[[null,null]]", &mut v).unwrap();
    assert_eq!(marshal(&v).unwrap(), br#"[["x","b"]]"#);
}

#[test]
fn test_encoder_and_indent() {
    let stream_test = vec![
        Value::Number(0.1),
        Value::String("hello".into()),
        Value::Null,
        Value::Bool(true),
        Value::Bool(false),
        Value::Array(vec![
            Value::String("a".into()),
            Value::String("b".into()),
            Value::String("c".into()),
        ]),
        Value::Object(BTreeMap::from([
            ("\u{212a}".into(), Value::String("Kelvin".into())),
            ("ß".into(), Value::String("long s".into())),
        ])),
        #[expect(clippy::approx_constant, reason = "Go streamTest literal")]
        Value::Number(3.14),
    ];

    let stream_encoded = concat!(
        "0.1\n",
        "\"hello\"\n",
        "null\n",
        "true\n",
        "false\n",
        "[\"a\",\"b\",\"c\"]\n",
        "{\"ß\":\"long s\",\"K\":\"Kelvin\"}\n",
        "3.14\n",
    );

    let mut out = Vec::new();
    for v in &stream_test {
        append_line(&mut out, v).unwrap();
    }
    assert_eq!(String::from_utf8(out).unwrap(), stream_encoded);

    let mut indented = Vec::new();
    for v in &stream_test {
        append_indent(&mut indented, v, "  ").unwrap();
    }
    let want_indented = concat!(
        "0.1\n",
        "\"hello\"\n",
        "null\n",
        "true\n",
        "false\n",
        "[\n  \"a\",\n  \"b\",\n  \"c\"\n]\n",
        "{\n  \"ß\": \"long s\",\n  \"K\": \"Kelvin\"\n}\n",
        "3.14\n",
    );
    assert_eq!(String::from_utf8(indented).unwrap(), want_indented);
}

#[test]
fn test_encode_string_and_html_escape() {
    let cases = [
        ("\x00", r#""\u0000""#),
        ("\x01", r#""\u0001""#),
        ("\x07", r#""\u0007""#),
        ("\x08", r#""\b""#),
        ("\x09", r#""\t""#),
        ("\x0a", r#""\n""#),
        ("\x0b", r#""\u000b""#),
        ("\x0c", r#""\f""#),
        ("\x0d", r#""\r""#),
        ("\x1f", r#""\u001f""#),
        (
            "<html>foo &\u{2028} \u{2029}</html>",
            r#""\u003chtml\u003efoo \u0026\u2028 \u2029\u003c/html\u003e""#,
        ),
    ];
    for (input, want) in cases {
        assert_eq!(String::from_utf8(marshal(input).unwrap()).unwrap(), want);
    }

    // Invalid UTF-8 bytes are replaced one-by-one with U+FFFD.
    let bs = ByteString::from(vec![b'a', 0xff, 0xc2, 0xc2, b'b']);
    assert_eq!(
        String::from_utf8(marshal(&bs).unwrap()).unwrap(),
        "\"a\u{fffd}\u{fffd}\u{fffd}b\""
    );
}

#[test]
fn test_unsupported_values() {
    for (val, want) in [
        (f64::NAN, "json: unsupported value: NaN"),
        (f64::INFINITY, "json: unsupported value: +Inf"),
        (f64::NEG_INFINITY, "json: unsupported value: -Inf"),
    ] {
        let err = marshal(&val).unwrap_err();
        assert_eq!(err.to_string(), want);
    }
}

#[test]
fn test_marshal_float() {
    let digits = "1.2345678901234567890123";
    for i in (2..=digits.len()).rev() {
        for exp in -30..=30 {
            for sign in ['+', '-'] {
                let s = format!("{sign}{}e{exp}", &digits[..i]);
                let f: f64 = s.parse().unwrap();
                for candidate in [f, f.next_up(), f.next_down()] {
                    let out = String::from_utf8(marshal(&candidate).unwrap()).unwrap();
                    let parsed: f64 = out.parse().unwrap();
                    assert_eq!(parsed, candidate, "out={out}");
                    assert_eq!(parsed.is_sign_negative(), candidate.is_sign_negative());
                    assert!(!out.starts_with('+'), "leading plus: {out}");
                    assert!(!out.contains('p'), "binary exponent: {out}");
                    assert!(!out.ends_with('.'), "trailing dot: {out}");
                }
            }
        }
    }
}

#[test]
fn test_omit_empty_and_zero() {
    #[derive(Default)]
    struct Optionals {
        sr: String,
        so: String,
        io: isize,
        slo: GoSlice<String>,
        slo_non_nil: GoSlice<String>,
        mo: GoMap<String>,
        fo: f64,
        bo: bool,
        uo: usize,
        addr: Addr,
        nb: NullBool,
    }
    json_struct! {
        encode Optionals = "json"."Optionals" {
            sr: "sr",
            so: "so" omitempty,
            io: "io" omitempty,
            slo: "slo" omitempty,
            slo_non_nil: "slononnil" omitempty,
            mo: "mo" omitempty,
            fo: "fo" omitempty,
            bo: "bo" omitempty,
            uo: "uo" omitempty,
            addr: "addr" omitzero,
            nb: "nb" omitempty,
        }
    }

    let o = Optionals {
        slo_non_nil: GoSlice::from(vec![]),
        mo: GoMap::from(BTreeMap::new()),
        ..Optionals::default()
    };
    let got = String::from_utf8(marshal(&o).unwrap()).unwrap();
    assert_eq!(got, r#"{"sr":""}"#);
}

#[test]
fn test_decoder_stream_tokens_and_errors() {
    // TestDecoder: stream without newlines.
    let mut dec = Decoder::new(Cursor::new(
        r#"0.1"hello"nulltruefalse["a","b"]{"x":1}3.14"#,
    ));
    let mut got = Vec::new();
    for _ in 0..8 {
        let mut v = Value::Null;
        dec.decode(&mut v).unwrap();
        got.push(v);
    }
    assert_eq!(got.len(), 8);
    let mut extra = Value::Null;
    assert!(dec.decode(&mut extra).unwrap_err().is_eof());

    // TestDecodeInStream: mixed Token and Decode.
    let mut dec = Decoder::new(Cursor::new(r#" { "obj" : [ { "a" : 1 } ] } "#));
    assert_eq!(dec.token().unwrap(), Token::Delim('{'));
    assert_eq!(dec.token().unwrap(), Token::String("obj".into()));
    assert_eq!(dec.token().unwrap(), Token::Delim('['));
    let mut inner = Value::Null;
    dec.decode(&mut inner).unwrap();
    assert_eq!(
        inner,
        Value::Object(BTreeMap::from([("a".into(), Value::Number(1.0))]))
    );
    assert_eq!(dec.token().unwrap(), Token::Delim(']'));
    assert_eq!(dec.token().unwrap(), Token::Delim('}'));
    assert!(dec.token().unwrap_err().is_eof());

    // TestTokenError cases.
    let token_cases: &[(&str, &str)] = &[
        ("", "EOF"),
        ("{", "EOF"),
        ("{\"", "unexpected EOF"),
        ("{\"k\"", "EOF"),
        ("{\"k\":", "EOF"),
        ("{\"k\",", "invalid character ',' after object key"),
        ("{\"k\"}", "invalid character '}' after object key"),
        (" [0", "EOF"),
        ("[0.", "unexpected EOF"),
        ("[0. ", "invalid character ' ' in numeric literal"),
        ("[0,", "EOF"),
        ("[0:", "invalid character ':' after array element"),
        ("n", "unexpected EOF"),
        ("nul", "unexpected EOF"),
        (
            "fal ",
            "invalid character ' ' in literal false (expecting 's')",
        ),
        ("false", "EOF"),
        (r#"{"foo":1}{"bar":2}"#, "EOF"),
    ];
    for &(input, want_err) in token_cases {
        let mut d = Decoder::new(Cursor::new(input));
        let err = loop {
            match d.token() {
                Ok(_) => {}
                Err(err) => break err,
            }
        };
        assert_eq!(err.to_string(), want_err, "input {input:?}");
    }

    // Read error propagation at EOF.
    struct FailAfter {
        data: &'static [u8],
        pos: usize,
    }
    impl Read for FailAfter {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let rest = &self.data[self.pos..];
            if rest.is_empty() {
                return Err(io::Error::other("unexpected EOF"));
            }
            let n = rest.len().min(buf.len());
            buf[..n].copy_from_slice(&rest[..n]);
            self.pos += n;
            Ok(n)
        }
    }
    let mut d = Decoder::new(FailAfter {
        data: br#"{"foo":1}{"bar":2}"#,
        pos: 0,
    });
    let err = loop {
        match d.token() {
            Ok(_) => {}
            Err(err) => break err,
        }
    };
    assert_eq!(err.to_string(), "unexpected EOF");
}

#[test]
fn test_equal_fold() {
    for (a, b, want) in [
        ("", "", true),
        ("123abc", "123ABC", true),
        ("abc", "xyz", false),
        ("\u{212a}ELVINS", "kelvins", true),
        ("\u{17f}", "s", true),
        ("AESKey", "aesKey", true),
        ("AES_KEY", "aes_key", true),
        ("AES_KEY", "aes-key", false),
        ("AES Key", "aeskey", false),
    ] {
        assert_eq!(eq_fold(a, b), want, "eq_fold({a:?}, {b:?})");
    }
}
