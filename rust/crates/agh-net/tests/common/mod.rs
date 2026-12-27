//! The Go oracle, `rust/oracle/config`.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use agh_json::{Base64, Value};

pub fn tmp(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    dir
}

pub fn b64(data: &[u8]) -> String {
    String::from_utf8(agh_json::marshal(&Base64(data)).unwrap()).unwrap()
}

pub fn unb64(s: &str) -> Vec<u8> {
    let (mut acc, mut bits, mut out) = (0_u32, 0, Vec::new());
    for c in s.bytes().filter(|&c| c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            _ => 63,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }

    out
}

pub struct Oracle {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    pub fn start(name: &str) -> Self {
        Self::start_package(name, "./rust/oracle/config")
    }

    pub fn start_package(name: &str, package: &str) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .unwrap();
        let exe = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("oracle-{name}-{}", std::process::id()));
        let status = Command::new("go")
            .current_dir(root)
            .args(["build", "-o"])
            .arg(&exe)
            .arg(package)
            .status()
            .expect("go is needed for the oracle");
        assert!(status.success(), "the oracle does not build");

        let mut child = Command::new(&exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        std::fs::remove_file(&exe).unwrap();

        Self {
            stdin: child.stdin.take(),
            stdout: BufReader::with_capacity(1 << 20, child.stdout.take().unwrap()),
            child,
        }
    }

    /// Sends one request and returns the `ok` value or the `err` text.
    pub fn call(&mut self, request: &str) -> Result<Value, String> {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{request}").unwrap();
        stdin.flush().unwrap();

        let mut line = String::new();
        assert!(
            self.stdout.read_line(&mut line).unwrap() > 0,
            "the oracle stopped at {request}"
        );
        let mut v = Value::Null;
        agh_json::unmarshal(line.as_bytes(), &mut v).unwrap();
        let Value::Object(mut m) = v else {
            panic!("{line}")
        };
        match m.remove("err") {
            Some(Value::String(e)) => Err(e),
            _ => Ok(m.remove("ok").unwrap_or_default()),
        }
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        self.stdin = None;
        let _ = self.child.wait();
    }
}

pub fn field<'a>(v: &'a Value, name: &str) -> &'a Value {
    match v {
        Value::Object(m) => m.get(name).unwrap_or(&Value::Null),
        _ => panic!("not an object: {v:?}"),
    }
}

pub fn items(v: &Value) -> &[Value] {
    match v {
        Value::Array(a) => a,
        Value::Null => &[],
        _ => panic!("not an array: {v:?}"),
    }
}

pub fn text(v: &Value) -> &str {
    match v {
        Value::String(s) => s,
        _ => panic!("not a string: {v:?}"),
    }
}
