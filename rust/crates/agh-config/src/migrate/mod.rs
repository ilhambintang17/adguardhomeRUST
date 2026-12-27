//! The migrations of the configuration schema, `internal/configmigrate`.

mod early;
mod late;
mod object;

use std::collections::BTreeMap;
use std::path::PathBuf;

use agh_base::Error;

use crate::LAST_SCHEMA_VERSION;
use crate::yaml::{Out, RootMap, Value, encode, unmarshal, with_stack};
use object::{Kind, Obj, Step, field};

/// Settings of [`Migrator`].
#[derive(Clone, Debug, Default)]
pub struct Migrator {
    /// The working directory, from which some migrations delete old files.
    pub working_dir: PathBuf,
    /// The directory of the data of AdGuard Home.
    pub data_dir: String,
    /// Whether the `--no-etc-hosts` option has been given.
    pub legacy_no_etc_hosts: bool,
}

/// The result of [`Migrator::migrate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Migrated {
    /// The file, which is the original one if `upgraded` is false.
    pub body: Vec<u8>,
    /// Whether any migration has run.
    pub upgraded: bool,
}

type Migration = fn(&Migrator, &mut Obj) -> Step;

/// The migration at index `i` makes version `i + 1` from version `i`.
const MIGRATIONS: [Migration; LAST_SCHEMA_VERSION as usize] = [
    early::v1,
    early::v2,
    early::v3,
    early::v4,
    early::v5,
    early::v6,
    early::v7,
    early::v8,
    early::v9,
    early::v10,
    early::v11,
    early::v12,
    early::v13,
    early::v14,
    late::v15,
    late::v16,
    late::v17,
    late::v18,
    late::v19,
    late::v20,
    late::v21,
    late::v22,
    late::v23,
    late::v24,
    late::v25,
    late::v26,
    late::v27,
    late::v28,
    late::v29,
    late::v30,
    late::v31,
    late::v32,
    late::v33,
    late::v34,
    late::v35,
];

impl Migrator {
    /// Upgrades the file `body` to the schema version `target`.
    ///
    /// Migrations 1 and 2 delete files of old versions from the working
    /// directory.
    pub fn migrate(&self, body: &[u8], target: u32) -> Result<Migrated, Error> {
        with_stack(body, || self.upgrade(body, target))
            .map_err(|e| Error::msg(format!("parsing config file for upgrade: {e}")))?
    }

    fn upgrade(&self, body: &[u8], target: u32) -> Result<Migrated, Error> {
        let mut root = RootMap(Some(BTreeMap::new()));
        unmarshal(body, &mut root)
            .map_err(|e| Error::msg(format!("parsing config file for upgrade: {e}")))?;

        let empty = Obj::new();
        let current = field(
            root.0.as_ref().unwrap_or(&empty),
            "schema_version",
            Kind::Int,
        )
        .map_err(Error::msg)?;
        let current = match current {
            // Go converts the int to uint.
            Some(Value::Int(n)) => n as u64,
            _ => 0,
        };

        let target = u64::from(target);
        let last = u64::from(LAST_SCHEMA_VERSION);
        if current > target {
            return Err(Error::msg(format!(
                "unknown current schema version {current}"
            )));
        } else if target > last {
            return Err(Error::msg(format!(
                "unknown target schema version {target}"
            )));
        } else if current == target {
            return Ok(Migrated {
                body: body.to_vec(),
                upgraded: false,
            });
        }

        // A file with only `null` gives a nil map, and Go panics on writing
        // the version into it.
        let Some(mut conf) = root.0 else {
            return Err(Error::msg(object::NIL_MAP));
        };

        let steps = MIGRATIONS
            .iter()
            .zip(1_u64..)
            .skip(usize::try_from(current).unwrap_or(usize::MAX))
            .take_while(|&(_, next)| next <= target);
        for (migration, next) in steps {
            conf.insert(b"schema_version".to_vec(), Value::Int(next as i64));
            migration(self, &mut conf).map_err(|e| {
                // A panic in Go is not wrapped.
                if e == object::NIL_MAP {
                    Error::msg(e)
                } else {
                    let cur = next - 1;
                    Error::msg(format!("migrating schema {cur} to {next}: {e}"))
                }
            })?;
        }

        Ok(Migrated {
            body: encode(&Out::from(&Value::Map(conf))),
            upgraded: true,
        })
    }
}
