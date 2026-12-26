//! Takes the time zone database that package `time/tzdata` puts into the Go
//! program.  It is the text of a string literal in the sources of Go.

use std::error::Error;
use std::path::PathBuf;
use std::process::Command;
use std::{env, fs};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-env-changed=GOROOT");
    let goroot = match env::var("GOROOT") {
        Ok(dir) => dir,
        // Run here, so that the toolchain is the one of `go.mod`.
        Err(_) => {
            let out = Command::new("go").args(["env", "GOROOT"]).output()?;
            if !out.status.success() {
                return Err("`go env GOROOT` failed".into());
            }

            String::from_utf8(out.stdout)?.trim().to_owned()
        }
    };
    let path = PathBuf::from(goroot).join("src/time/tzdata/zzipdata.go");
    println!("cargo::rerun-if-changed={}", path.display());
    let source = fs::read(&path).map_err(|err| format!("reading {}: {err}", path.display()))?;
    let zip = literal(&source).ok_or("zzipdata.go has another form")?;
    fs::write(
        PathBuf::from(env::var("OUT_DIR")?).join("zoneinfo.zip"),
        zip,
    )?;

    Ok(())
}

/// Returns the bytes of the string literal `zipdata`.  The only escapes in it
/// are of the form `\x00`.
fn literal(source: &[u8]) -> Option<Vec<u8>> {
    const START: &[u8] = b"const zipdata = \"";

    let start = source.windows(START.len()).position(|w| w == START)? + START.len();
    let mut rest = source.get(start..)?;
    let mut out = Vec::new();
    loop {
        rest = match rest {
            [b'"', ..] => return Some(out),
            [b'\\', b'x', a, b, rest @ ..] => {
                let digits = [*a, *b];
                let hex = std::str::from_utf8(&digits).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);

                rest
            }
            [b'\\', ..] | [] => return None,
            [b, rest @ ..] => {
                out.push(*b);

                rest
            }
        };
    }
}
