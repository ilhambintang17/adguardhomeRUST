use agh_base::Error;
use agh_base::bytestring::ByteString;
use agh_base::quote::quote;
use agh_base::url::{
    Url, Userinfo, Values, path_escape, path_unescape, query_escape, query_unescape,
    validate_http_url,
};

use super::netip::limit_long_zones;
use super::{arg, join, outcome};
use crate::common::{Op, Rng};

const URLS: &[&str] = &[
    "http://www.google.com",
    "http://www.google.com/",
    "http://www.google.com/file%20one%26two",
    "http://www.google.com/#file%20one%26two",
    "ftp://webmaster@www.google.com/",
    "ftp://john%20doe@www.google.com/",
    "http://www.google.com/?",
    "http://www.google.com/?foo=bar?",
    "http://www.google.com/?q=go+language",
    "http://www.google.com/a%20b?q=c+d",
    "http:www.google.com/?q=go+language",
    "http:%2f%2fwww.google.com/?q=go+language",
    "mailto:/webmaster@golang.org",
    "mailto:webmaster@golang.org",
    "/foo?query=http://bad",
    "//foo",
    "//user@foo/path?a=b",
    "///threeslashes",
    "http://user:password@google.com",
    "http://j@ne:password@google.com",
    "http://jane:p@ssword@google.com",
    "http://www.google.com/?q=go+language#foo&bar",
    "http://www.google.com/?q=go+language#foo%26bar",
    "file:///home/adg/rabbits",
    "MaIlTo:webmaster@golang.org",
    "a/b/c",
    "http://[fe80::1]/",
    "http://[fe80::1]:8080/",
    "http://[fe80::1%25en0]/",
    "http://[fe80::1%25%65%6e%301-._~]:8080/",
    "http://rest.rsc.io/foo%2fbar/baz%2Fquux?alt=media",
    "mysql://a,b,c/bar",
    "scheme://!$&'()*+,;=hello!:1/path",
    "http://host/!$&'()*+,;=:@[hello]",
    "http://192.168.0.2:/foo",
    "http://hello.世界.com/foo",
    "http://hello.%e4%b8%96%e7%95%8c.com/foo",
    "http://example.com//foo",
    "tcp://[2020::2020:20:2020:2020%25Windows%20Loves%20Spaces]:2020",
    "magnet:?xt=urn:btih:c12fe1c06bba254a9dc9f519b335aa7c1367a88a&dn",
    "postgres://host1:1,host2:2,host3:3",
    "https://1:2:3:4:5:6:7:8",
    "https://example.com:80:",
    "httpſ://example.com",
    "*",
    "",
    ":",
    "cache_object:foo/bar",
];

const URL_TOKENS: &[&str] = &[
    ":",
    "/",
    "//",
    "///",
    "?",
    "#",
    "@",
    "%",
    "%20",
    "%25",
    "%2f",
    "%FF",
    "%zz",
    "[",
    "]",
    "[::1]",
    "[fe80::1%25en0]",
    "http",
    "https",
    "httpſ",
    "file",
    "mailto",
    "a=1&b=2",
    "a;b",
    "+",
    " ",
    "\n",
    "\x7f",
    "|",
    "..",
    ".",
    "this:that",
];

const SCHEMES: &[&str] = &[
    "",
    "http",
    "https",
    "HTTP",
    "HtTpS",
    "http\u{017f}",
    "HTTPS\u{017f}",
    "file",
    "mailto",
    "ftp",
    "postgres",
];

fn quote_show(res: Result<ByteString, Error>) -> String {
    match res {
        Ok(s) => format!("OK:{}", quote(&s)),
        Err(e) => format!("E:{}", quote(e.to_string())),
    }
}

fn quote_err(res: Result<(), Error>) -> String {
    match res {
        Ok(()) => "<nil>".to_owned(),
        Err(e) => quote(e.to_string()),
    }
}

fn describe_url(u: &Url) -> Vec<u8> {
    let user_str = match &u.user {
        None => "none".to_owned(),
        Some(Userinfo {
            username,
            password: None,
        }) => format!("user:{}", quote(username)),
        Some(Userinfo {
            username,
            password: Some(p),
        }) => format!("pass:{}:{}", quote(username), quote(p)),
    };

    join!(
        quote(&u.scheme),
        quote(&u.opaque),
        user_str,
        quote(&u.host),
        quote(&u.path),
        quote(&u.raw_path),
        quote(&u.raw_query),
        quote(&u.fragment),
        quote(&u.raw_fragment),
        u.force_query,
        u.omit_host,
        quote(&*u.escaped_path()),
        quote(&*u.escaped_fragment()),
        quote(u.to_bytes()),
        quote(u.redacted()),
        quote(u.hostname()),
        quote(u.port()),
        u.is_abs(),
        quote(u.request_uri()),
        quote(u.query().encode()),
    )
}

fn build_url(a: &[Vec<u8>]) -> Url {
    let user = match a[2].as_slice() {
        b"user" => Some(Userinfo::new(a[3].clone())),
        b"pass" => Some(Userinfo::with_password(a[3].clone(), a[4].clone())),
        _ => None,
    };

    Url {
        scheme: std::str::from_utf8(&a[0]).unwrap().to_owned(),
        opaque: a[1].clone().into(),
        user,
        host: a[5].clone().into(),
        path: a[6].clone().into(),
        raw_path: a[7].clone().into(),
        raw_query: a[8].clone().into(),
        fragment: a[9].clone().into(),
        raw_fragment: a[10].clone().into(),
        force_query: a[11] == b"1",
        omit_host: a[12] == b"1",
    }
}

fn random_url(rng: &mut Rng) -> Vec<u8> {
    let mut s = rng.mutate(URLS, URL_TOKENS);
    limit_long_zones(&mut s);

    s
}

fn random_bytes(rng: &mut Rng) -> Vec<u8> {
    if rng.chance(2) {
        rng.mutate(
            &[
                "",
                "a",
                "/",
                "//host/path",
                "/a b",
                "/a%20b",
                "/WRONG/",
                "this:that",
                "here/this:that",
                "192.168.0.1:80",
                "[::1]:80",
                "[::1]",
                "foo:bar",
                "a=1&b=2",
                "%",
                "%2F",
                "*",
            ],
            URL_TOKENS,
        )
    } else {
        rng.text()
    }
}

pub fn ops() -> Vec<Op> {
    vec![
        Op {
            name: "url_escape",
            run: |a| Ok(join!(query_escape(&a[0]), path_escape(&a[0]))),
            random: |r| vec![random_bytes(r)],
        },
        Op {
            name: "url_unescape",
            run: |a| {
                Ok(join!(
                    quote_show(query_unescape(&a[0])),
                    quote_show(path_unescape(&a[0])),
                ))
            },
            random: |r| vec![random_bytes(r)],
        },
        Op {
            name: "url_parse",
            run: |a| outcome(Url::parse(&a[0]), |u| describe_url(&u)),
            random: |r| vec![random_url(r)],
        },
        Op {
            name: "url_parse_not_empty",
            run: |a| outcome(Url::parse_not_empty(&a[0]), |u| describe_url(&u)),
            random: |r| vec![random_url(r)],
        },
        Op {
            name: "url_parse_request_uri",
            run: |a| outcome(Url::parse_request_uri(&a[0]), |u| describe_url(&u)),
            random: |r| vec![random_url(r)],
        },
        Op {
            name: "url_resolve",
            run: |a| {
                let base = Url::parse(&a[0]).map_err(|e| format!("base: {e}").into_bytes())?;
                let rel = Url::parse(&a[1]).map_err(|e| format!("rel: {e}").into_bytes())?;

                Ok(describe_url(&base.resolve_reference(&rel)))
            },
            random: |r| vec![random_url(r), random_url(r)],
        },
        Op {
            name: "url_build",
            run: |a| {
                let u = build_url(a);
                let desc = String::from_utf8(describe_url(&u)).unwrap();

                Ok(join!(desc, quote_err(validate_http_url(Some(&u)))))
            },
            random: |r| {
                let scheme = if r.chance(4) {
                    String::from_utf8_lossy(&r.text()).into_owned().into_bytes()
                } else {
                    arg(r.pick(SCHEMES))
                };
                let user_mode = r.pick(&["none", "user", "pass"]).as_bytes().to_vec();
                let bool_arg = |r: &mut Rng| if r.chance(2) { b"1" } else { b"0" }.to_vec();

                vec![
                    scheme,
                    random_bytes(r),
                    user_mode,
                    random_bytes(r),
                    random_bytes(r),
                    random_bytes(r),
                    random_bytes(r),
                    random_bytes(r),
                    random_bytes(r),
                    random_bytes(r),
                    random_bytes(r),
                    bool_arg(r),
                    bool_arg(r),
                ]
            },
        },
        Op {
            name: "url_values",
            run: |a| {
                let (v, err) = Values::parse(&a[0]);
                let err_res = err.map_or(Ok(()), Err);

                Ok(join!(quote(v.encode()), quote_err(err_res)))
            },
            random: |r| {
                vec![r.mutate(
                    &[
                        "a=1&b=2",
                        "a=1&a=2&a=banana",
                        "a=1;b=2",
                        "a=%3B",
                        "a=%gh&b=%ij",
                        "a=1&b=2;c=3",
                        "a=%gh&b=1;c=2",
                        "&&&",
                    ],
                    URL_TOKENS,
                )]
            },
        },
        Op {
            name: "url_validate_http",
            run: |a| {
                if a[0] == b"__nil__" {
                    return Ok(quote_err(validate_http_url(None)).into_bytes());
                }
                let u = Url {
                    scheme: std::str::from_utf8(&a[0]).unwrap().to_owned(),
                    host: a[1].clone().into(),
                    path: a[2].clone().into(),
                    ..Url::default()
                };

                Ok(quote_err(validate_http_url(Some(&u))).into_bytes())
            },
            random: |r| {
                if r.chance(10) {
                    return vec![b"__nil__".to_vec(), vec![], vec![]];
                }
                let scheme = if r.chance(3) {
                    String::from_utf8_lossy(&r.text()).into_owned().into_bytes()
                } else {
                    arg(r.pick(SCHEMES))
                };
                let mut host = random_bytes(r);
                let path = random_bytes(r);
                if scheme == b"__nil__" {
                    host.push(b'x');
                }
                let scheme = if scheme == b"__nil__" {
                    b"nil".to_vec()
                } else {
                    scheme
                };

                vec![scheme, host, path]
            },
        },
    ]
}
