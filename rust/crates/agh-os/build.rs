//! Collects the data for the version text.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // See `src/version.rs`.
    for name in [
        "AGH_VERSION",
        "AGH_CHANNEL",
        "AGH_COMMIT_TIME",
        "AGH_GOARM",
        "AGH_GOMIPS",
    ] {
        println!("cargo::rerun-if-env-changed={name}");
    }

    let rustc = env::var("RUSTC")?;
    let out = Command::new(rustc).arg("--version").output()?;
    let version = String::from_utf8(out.stdout)?;
    println!("cargo::rustc-env=AGH_RUSTC_VERSION={}", version.trim());

    let lock = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?).join("../../Cargo.lock");
    println!("cargo::rerun-if-changed={}", lock.display());

    // Without the file the version text has no list of dependencies.
    let lock = fs::read_to_string(lock).unwrap_or_default();
    let out = PathBuf::from(env::var("OUT_DIR")?).join("dependencies.txt");
    fs::write(out, format_dependencies(&lock)?)?;

    Ok(())
}

/// Lists the packages from a `Cargo.lock` in the format of the original.  The
/// packages of this workspace have no checksum, so they aren't in the list.
fn format_dependencies(lock: &str) -> Result<String, std::fmt::Error> {
    let mut res = String::new();
    for package in lock.split("[[package]]").skip(1) {
        let field = |name: &str| {
            package.lines().find_map(|line| {
                let value = line.strip_prefix(name)?.strip_prefix(" = \"")?;

                value.strip_suffix('"')
            })
        };

        if let (Some(name), Some(version), Some(sum)) =
            (field("name"), field("version"), field("checksum"))
        {
            writeln!(res, "\t{name}@v{version}(sum: {sum})")?;
        }
    }

    Ok(res)
}
