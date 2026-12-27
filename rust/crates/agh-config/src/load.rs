//! Loading of the file at the start, `parseConfig` of `internal/home`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::{fs, io};

use agh_base::Error;
use agh_base::duration::{DayDuration, Duration};
use agh_os::errno::PathError;

use crate::codec::Uid;
use crate::migrate::Migrator;
use crate::model::{Config, Filter, LogConfig};
use crate::validate::{self, Invalid};
use crate::yaml::{Value, unmarshal, with_stack};
use crate::{LAST_SCHEMA_VERSION, path};

/// The permissions of the configuration file.
const PERM: u32 = 0o600;

/// Settings of [`load`] and [`parse`].
#[derive(Clone, Debug, Default)]
pub struct LoadOptions {
    /// The working directory.
    pub work_dir: PathBuf,
    /// Whether the `--no-etc-hosts` option has been given.
    pub legacy_no_etc_hosts: bool,
}

/// A loaded configuration.
#[derive(Clone, Debug)]
pub struct Loaded {
    pub config: Config,
    /// The new contents of the file if its schema has been upgraded.
    pub upgraded: Option<Vec<u8>>,
    /// What the caller should log.
    pub warnings: Vec<String>,
}

/// Why a file could not be loaded.
#[derive(Debug)]
pub struct LoadError {
    /// The error with the text of Go.
    pub error: Error,
    /// What the caller should log before the error.
    pub warnings: Vec<String>,
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.error)
    }
}

impl From<Error> for LoadError {
    fn from(error: Error) -> Self {
        Self {
            error,
            warnings: Vec::new(),
        }
    }
}

/// The log settings of the file before the migrations, `readLogSettings`.
fn log_settings(body: &[u8]) -> Box<LogConfig> {
    let mut conf = Config::default();
    // Go ignores the errors and keeps what it could decode.
    let _ignored = unmarshal(body, &mut conf);

    conf.log.unwrap_or_else(|| {
        Box::new(LogConfig {
            enabled: true,
            max_age: 3,
            max_size: 100,
            ..LogConfig::default()
        })
    })
}

fn assign_uids(seen: &mut HashSet<Uid>, filters: &mut [Filter]) -> Result<(), String> {
    for (i, f) in filters.iter_mut().enumerate() {
        if f.uid == Uid::default() {
            f.uid = Uid::new_v7().map_err(|e| format!("generating uid: {e}"))?;
        } else if seen.contains(&f.uid) {
            return Err(format!("filters: at index {i}: duplicate uid {}", f.uid));
        }
        seen.insert(f.uid);
    }

    Ok(())
}

/// Whether an element of `dns.bind_hosts` is a mapping with an empty value,
/// which is what an unquoted address with a colon at the end gives.
fn needs_quotes(body: &[u8]) -> bool {
    let mut root = Value::Null;
    if unmarshal(body, &mut root).is_err() {
        return false;
    }
    let get = |v: &Value, key: &str| match v {
        Value::Map(m) => m.get(key.as_bytes()).cloned(),
        _ => None,
    };
    let hosts = get(&root, "dns").and_then(|dns| get(&dns, "bind_hosts"));

    matches!(hosts, Some(Value::Seq(hosts)) if hosts.iter().any(|h| {
        matches!(h, Value::Map(m) if m.values().any(|v| *v == Value::Null))
    }))
}

fn finish(body: &[u8], log: Box<LogConfig>) -> Result<(Config, Vec<String>), LoadError> {
    let mut conf = Config::default_config();
    conf.log = Some(log);
    unmarshal(body, &mut conf).map_err(Error::msg)?;

    let mut seen = HashSet::new();
    assign_uids(&mut seen, &mut conf.filters)
        .map_err(|e| Error::msg(format!("assigning blocklist filter uids: {e}")))?;
    assign_uids(&mut seen, &mut conf.whitelist_filters)
        .map_err(|e| Error::msg(format!("assigning allowlist filter uids: {e}")))?;

    let mut warnings = Vec::new();
    if let Err(invalid) = validate::check(&mut conf, &mut warnings) {
        let error = match invalid {
            Invalid::Other(e) => Error::msg(e),
            Invalid::BindHost(e) => {
                if needs_quotes(body) {
                    warnings.push(
                        "quote addresses that end with a colon in 'dns.bind_hosts'".to_owned(),
                    );
                }

                Error::msg(e)
            }
        };

        return Err(LoadError { error, warnings });
    }

    if conf.dns.upstream_timeout.0.0 == 0 {
        conf.dns.upstream_timeout = DayDuration(Duration(Duration::SECOND.0 * 10));
    }

    Ok((conf, warnings))
}

fn migrator(opts: &LoadOptions) -> Migrator {
    let work_dir = opts.work_dir.to_string_lossy();

    Migrator {
        working_dir: opts.work_dir.clone(),
        data_dir: path::join(&[&work_dir, "data"]),
        legacy_no_etc_hosts: opts.legacy_no_etc_hosts,
    }
}

/// Upgrades, decodes, and checks the contents of a file.  Nothing is written,
/// but the migrations from very old versions delete files of the working
/// directory.
pub fn parse(body: &[u8], opts: &LoadOptions) -> Result<Loaded, LoadError> {
    with_stack(body, || parse_body(body, opts)).map_err(Error::msg)?
}

fn parse_body(body: &[u8], opts: &LoadOptions) -> Result<Loaded, LoadError> {
    let log = log_settings(body);
    let migrated = migrator(opts).migrate(body, LAST_SCHEMA_VERSION)?;
    let (config, warnings) = finish(&migrated.body, log)?;

    Ok(Loaded {
        config,
        upgraded: migrated.upgraded.then_some(migrated.body),
        warnings,
    })
}

/// The path of the configuration file, `configFilePath`.
fn file_path(work_dir: &Path, conf_path: &Path) -> PathBuf {
    if conf_path.is_absolute() {
        fs::canonicalize(conf_path).unwrap_or_else(|_| conf_path.to_path_buf())
    } else {
        work_dir.join(conf_path)
    }
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    fs::read(path).map_err(|e: io::Error| PathError::new("open", path, e).into())
}

/// Reads the file at `conf_path`, writes it back if its schema was old, and
/// returns the settings.
pub fn load(conf_path: &Path, opts: &LoadOptions) -> Result<Loaded, LoadError> {
    let body = read(&file_path(&opts.work_dir, conf_path))?;

    with_stack(&body, || load_body(conf_path, &body, opts)).map_err(Error::msg)?
}

fn load_body(conf_path: &Path, body: &[u8], opts: &LoadOptions) -> Result<Loaded, LoadError> {
    let log = log_settings(body);
    let migrated = migrator(opts).migrate(body, LAST_SCHEMA_VERSION)?;
    if migrated.upgraded {
        let path = file_path(&opts.work_dir, conf_path);
        agh_os::renameio::write_file(&path, &migrated.body, PERM)
            .map_err(|e| Error::msg(format!("writing new config: {e}")))?;
    }
    let (config, warnings) = finish(&migrated.body, log)?;

    Ok(Loaded {
        config,
        upgraded: migrated.upgraded.then_some(migrated.body),
        warnings,
    })
}
