//! Embeds the built frontend (`build/static` of the repository), as `main.go`
//! does with `//go:embed build`.  Without a built frontend the table is empty.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs, io};

fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            walk(root, &path, out)?;
        } else if let Some(name) = path.strip_prefix(root).ok().and_then(Path::to_str) {
            out.push((name.to_owned(), path.clone()));
        }
    }

    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-env-changed=AGH_FRONTEND_DIR");

    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let dir = env::var_os("AGH_FRONTEND_DIR")
        .map_or_else(|| manifest.join("../../../build/static"), PathBuf::from);
    println!("cargo::rerun-if-changed={}", dir.display());

    let mut files = Vec::new();
    if dir.is_dir() {
        walk(&dir, &dir, &mut files)?;
    }
    files.sort();

    let mut code = "pub(crate) const EMBEDDED: &[(&str, &[u8])] = &[\n".to_owned();
    for (name, path) in files {
        let path = fs::canonicalize(path)?;
        writeln!(code, "    ({name:?}, include_bytes!({path:?})),")?;
    }
    code.push_str("];\n");

    fs::write(PathBuf::from(env::var("OUT_DIR")?).join("frontend.rs"), code)?;

    Ok(())
}
