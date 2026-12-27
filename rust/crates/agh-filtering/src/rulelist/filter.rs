//! One rule list of the storage, `rulelist/filter.go`.

use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use agh_base::url::Url;
use agh_os::renameio::PendingFile;

use super::{ParseResult, Uid, parse_reader};
use crate::download::parse_body;
use crate::fsutil;
use crate::http::HttpClient;

const PERM_FILE: u32 = 0o600;

/// The configuration of a [`Filter`].
pub struct FilterConfig {
    /// An `http`, `https`, or `file` URL.
    pub url: Option<Url>,
    pub name: String,
    pub uid: Uid,
    /// The ID in the filtering engine.
    pub list_id: u64,
    pub enabled: bool,
}

/// `rulelist.Filter`.
pub struct Filter {
    url: Url,
    name: String,
    pub(super) uid: Uid,
    pub(super) list_id: u64,
    pub(super) rules: Option<Vec<u8>>,
    pub(super) checksum: u32,
    rules_count: usize,
    pub(super) enabled: bool,
}

/// Writes to the cache file and keeps the data.
struct Tee<'a> {
    file: &'a mut PendingFile,
    data: &'a mut Vec<u8>,
}

impl Write for Tee<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.data.extend_from_slice(buf);
        self.file.write_all(buf)?;

        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn wrap(context: &str, err: impl std::fmt::Display) -> agh_base::Error {
    agh_base::Error::msg(format!("{context}: {err}"))
}

impl Filter {
    /// `rulelist.NewFilter`.  A refresh must come before the use.
    pub fn new(conf: FilterConfig) -> Result<Self, agh_base::Error> {
        let url = conf.url.ok_or_else(|| agh_base::Error::msg("no url"))?;
        if !matches!(url.scheme.as_str(), "http" | "https" | "file") {
            return Err(agh_base::Error::msg(format!(
                "bad url scheme: {}",
                agh_base::quote::quote(&url.scheme)
            )));
        }

        Ok(Self {
            url,
            name: conf.name,
            uid: conf.uid,
            list_id: conf.list_id,
            rules: None,
            checksum: 0,
            rules_count: 0,
            enabled: conf.enabled,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn rules_count(&self) -> usize {
        self.rules_count
    }

    fn cache_path(&self, cache_dir: &Path) -> PathBuf {
        cache_dir.join(format!("{}.txt", self.uid))
    }

    /// Downloads or copies the list into the cache file.
    pub async fn refresh(
        &mut self,
        client: &dyn HttpClient,
        cache_dir: &Path,
        max_size: u64,
    ) -> Result<ParseResult, agh_base::Error> {
        let cache_path = self.cache_path(cache_dir);
        let res = if self.url.scheme == "file" {
            self.set_from_file(&cache_path)
                .map_err(|err| wrap("setting from file", err))?
        } else {
            self.set_from_http(client, &cache_path, max_size)
                .await
                .map_err(|err| wrap("setting from http", err))?
        };

        if self.checksum != res.checksum {
            self.checksum = res.checksum;
            self.rules_count = res.rules_count;
            self.set_name(&res.title);
        }

        Ok(res)
    }

    async fn set_from_http(
        &mut self,
        client: &dyn HttpClient,
        cache_path: &Path,
        max_size: u64,
    ) -> Result<ParseResult, agh_base::Error> {
        let url = self.url.to_string();
        let mut resp = client
            .get(&url)
            .await
            .map_err(|err| wrap("requesting from http url", err))?;
        if resp.status != 200 {
            return Err(agh_base::Error::msg(format!(
                "got status code {}, want 200",
                resp.status
            )));
        }

        let mut file = PendingFile::new(cache_path, PERM_FILE)
            .map_err(|err| wrap("creating temp file", err))?;
        let mut data = Vec::new();
        let mut tee = Tee {
            file: &mut file,
            data: &mut data,
        };
        // An error drops the pending file, which removes it.
        let res = parse_body(resp.body.as_mut(), max_size, &mut tee)
            .await
            .map_err(|err| {
                wrap(
                    &format!(
                        "parsing response from http url {}",
                        agh_base::quote::quote(&url)
                    ),
                    err,
                )
            })?;
        file.close_replace()?;
        self.rules = Some(data);

        Ok(res)
    }

    fn set_from_file(&mut self, cache_path: &Path) -> Result<ParseResult, agh_base::Error> {
        let mut tmp = PendingFile::new(cache_path, PERM_FILE)
            .map_err(|err| wrap("creating temp file", err))?;
        let path = PathBuf::from(OsStr::from_bytes(&self.url.path));
        let src = fsutil::open(&path).map_err(|err| wrap("opening src file", err))?;
        let res = parse_reader(src, &mut tmp).map_err(|err| wrap("copying src file", err))?;
        tmp.close_replace()?;

        let mut data = Vec::new();
        fsutil::open(cache_path)
            .and_then(|mut f| {
                f.read_to_end(&mut data)
                    .map_err(|err| wrap("reading", err))
            })
            .map_err(|err| wrap("opening new rule list", err))?;
        self.rules = Some(data);

        Ok(res)
    }

    fn set_name(&mut self, title: &str) {
        if !self.name.is_empty() {
            return;
        }

        self.name = if title.is_empty() {
            format!("List {}", self.uid)
        } else {
            title.to_owned()
        };
    }
}
