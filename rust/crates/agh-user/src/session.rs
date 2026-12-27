//! The sessions of web users, kept in `sessions.db` as the original does.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agh_base::{Error, ResultExt as _};
use agh_os::errno::ErrnoText;
use agh_os::log::{self, KEY_ERROR, Logger};
use parking_lot::Mutex;

use crate::{Db, Login, User, UserId, random};

/// The length of a session token.
pub const SESSION_TOKEN_LEN: usize = 16;

/// The token of a session.
pub type SessionToken = [u8; SESSION_TOKEN_LEN];

/// The bucket of the sessions.
const BUCKET: &[u8] = b"sessions-2";

/// How long to wait for another process to give up the database.
const OPEN_TIMEOUT: Duration = Duration::from_secs(1);

/// The permissions of a new database, `aghos.DefaultPermFile`.
const PERM: u32 = 0o600;

/// A new random token.
pub fn new_session_token() -> SessionToken {
    random()
}

/// A session of a web user.
#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    pub expire: SystemTime,
    pub user_login: Login,
    pub token: SessionToken,
    pub user_id: UserId,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("expire", &self.expire)
            .field("user_login", &self.user_login)
            .field("token", &"[REDACTED]")
            .field("user_id", &self.user_id)
            .finish()
    }
}

/// The current time.
pub trait Clock: Send + Sync {
    fn now(&self) -> SystemTime;
}

/// The clock of the system.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Handling of the sessions of web users.
pub trait SessionStorage: Send + Sync {
    /// Creates a session for the user.
    fn new_session(&self, user: &User) -> Result<Session, Error>;

    /// The session of the token, if it is there and not expired.
    fn find_by_token(&self, token: &SessionToken) -> Result<Option<Session>, Error>;

    /// Removes the session of the token.
    fn delete_by_token(&self, token: &SessionToken) -> Result<(), Error>;
}

/// The configuration of a [`DefaultSessionStorage`].
pub struct SessionStorageConfig<'a> {
    pub logger: Logger,
    pub clock: Arc<dyn Clock>,
    pub user_db: Arc<dyn Db>,
    pub db_path: &'a Path,
    pub session_ttl: Duration,
}

struct State {
    db: agh_bbolt::Db,
    sessions: HashMap<SessionToken, Session>,
}

/// The [`SessionStorage`] in a bbolt file.  Dropping it closes the file.
pub struct DefaultSessionStorage {
    state: Mutex<State>,
    logger: Logger,
    clock: Arc<dyn Clock>,
    ttl: Duration,
}

impl DefaultSessionStorage {
    /// Opens the database and loads the sessions, removing those that are
    /// broken, expired or of unknown users.
    pub fn new(conf: SessionStorageConfig<'_>) -> Result<Self, Error> {
        let path = conf.db_path;
        let db = agh_bbolt::Db::open(path, PERM, Some(OPEN_TIMEOUT)).map_err(|err| {
            let invalid = matches!(err, agh_bbolt::Error::Invalid);
            let err = match err {
                agh_bbolt::Error::Io(e) => {
                    Error::msg(format!("open {}: {}", path.display(), ErrnoText(&e)))
                }
                other => Error::msg(other.to_string()),
            };
            log::error!(
                conf.logger,
                "opening db",
                "filename" => %path.display(),
                KEY_ERROR => %err,
            );
            if invalid {
                conf.logger.log_lines(
                    log::Level::Error,
                    "",
                    "AdGuard Home cannot be initialized due to an incompatible file system.\n\
                     Please read the explanation here: \
                     https://adguard-dns.io/kb/adguard-home/getting-started/#limitations",
                );
            }

            err
        })?;

        let mut state = State {
            db,
            sessions: HashMap::new(),
        };
        load(&mut state, &conf).context("loading sessions")?;

        Ok(Self {
            state: Mutex::new(state),
            logger: conf.logger,
            clock: conf.clock,
            ttl: conf.session_ttl,
        })
    }

    fn remove(&self, state: &mut State, token: &SessionToken) -> Result<(), Error> {
        let res = remove(&mut state.db, token);
        match &res {
            Ok(()) => {
                log::debug!(self.logger, "removed session from db");
                state.sessions.remove(token);
            }
            Err(err) => log::error!(self.logger, "deleting session", KEY_ERROR => %err),
        }

        res
    }
}

impl SessionStorage for DefaultSessionStorage {
    fn new_session(&self, user: &User) -> Result<Session, Error> {
        let now = self.clock.now();
        let session = Session {
            token: new_session_token(),
            user_id: user.id,
            user_login: user.login.clone(),
            expire: now.checked_add(self.ttl).unwrap_or(now),
        };

        let mut state = self.state.lock();
        store(&mut state.db, &session).context("storing session")?;
        state.sessions.insert(session.token, session.clone());

        Ok(session)
    }

    fn find_by_token(&self, token: &SessionToken) -> Result<Option<Session>, Error> {
        let mut state = self.state.lock();
        let Some(session) = state.sessions.get(token) else {
            return Ok(None);
        };

        if self.clock.now() > session.expire {
            self.remove(&mut state, token).context("expired session")?;

            return Ok(None);
        }

        Ok(Some(session.clone()))
    }

    fn delete_by_token(&self, token: &SessionToken) -> Result<(), Error> {
        self.remove(&mut self.state.lock(), token)
    }
}

fn db_error(err: agh_bbolt::Error) -> Error {
    Error::msg(err.to_string())
}

fn store(db: &mut agh_bbolt::Db, session: &Session) -> Result<(), Error> {
    let mut tx = db
        .begin()
        .map_err(db_error)
        .context("starting transaction")?;
    tx.create_bucket_if_not_exists(BUCKET)
        .map_err(db_error)
        .context("creating bucket")?;
    tx.put(BUCKET, &session.token, &encode_session(session))
        .map_err(db_error)
        .context("putting data")?;

    tx.commit()
        .map_err(db_error)
        .context("committing transaction")
}

fn remove(db: &mut agh_bbolt::Db, token: &SessionToken) -> Result<(), Error> {
    let mut tx = db
        .begin()
        .map_err(db_error)
        .context("starting transaction")?;
    match tx.get(BUCKET, token) {
        Err(agh_bbolt::Error::BucketNotFound) => return Err(Error::msg("no bucket")),
        res => res.map_err(db_error).context("removing data")?,
    };
    tx.delete(BUCKET, token)
        .map_err(db_error)
        .context("removing data")?;

    tx.commit()
        .map_err(db_error)
        .context("committing transaction")
}

fn load(state: &mut State, conf: &SessionStorageConfig<'_>) -> Result<(), Error> {
    let mut tx = state
        .db
        .begin()
        .map_err(db_error)
        .context("starting transaction")?;
    let entries = match tx.entries(BUCKET) {
        Err(agh_bbolt::Error::BucketNotFound) => return Ok(()),
        res => res
            .map_err(db_error)
            .context("iterating over sessions")
            .context("processing sessions")?,
    };

    let now = conf.clock.now();
    let mut invalid = Vec::new();
    for (key, value) in entries {
        // A bucket inside the bucket has no value.
        let mut session = match decode_session(value.as_deref().unwrap_or_default()) {
            Ok(s) => s,
            Err(err) => {
                log::debug!(conf.logger, "deserializing session", KEY_ERROR => %err);
                invalid.push(key);

                continue;
            }
        };

        if now > session.expire {
            invalid.push(key);

            continue;
        }

        let Some(user) = conf.user_db.by_login(&session.user_login) else {
            log::debug!(conf.logger, "no saved user by name", "name" => %session.user_login);
            invalid.push(key);

            continue;
        };

        // The original takes the first bytes of the key, and panics if there
        // are too few.
        let Some(&token) = key.first_chunk::<SESSION_TOKEN_LEN>() else {
            return Err(Error::msg(format!(
                "cannot convert slice with length {} to array or pointer to array with length 16",
                key.len(),
            )));
        };
        session.token = token;
        session.user_id = user.id;
        state.sessions.insert(token, session);
    }

    if invalid.is_empty() {
        log::debug!(conf.logger, "loading sessions from db", "stored" => state.sessions.len());

        return Ok(());
    }

    let mut errs = Vec::new();
    for key in &invalid {
        if let Err(err) = tx.delete(BUCKET, key) {
            errs.push(db_error(err));
        }
    }
    if let Some(err) = Error::join(errs) {
        return Err(err
            .context("deleting sessions")
            .context("processing sessions"));
    }

    tx.commit()
        .map_err(db_error)
        .context("committing transaction")?;

    log::debug!(
        conf.logger,
        "loading sessions from db",
        "stored" => state.sessions.len(),
        "removed" => invalid.len(),
    );

    Ok(())
}

/// The value of a session in the database: the expiration in seconds, the
/// length of the login and the login, numbers in big endian.
pub fn decode_session(data: &[u8]) -> Result<Session, Error> {
    let Some((&[e0, e1, e2, e3, n0, n1], name)) = data.split_first_chunk::<6>() else {
        return Err(Error::msg(format!(
            "length of the data is less than expected: got {}",
            data.len(),
        )));
    };

    let name_len = u16::from_be_bytes([n0, n1]);
    if name.len() != usize::from(name_len) {
        return Err(Error::msg(format!(
            "login: expected length {name_len}, got {}",
            name.len(),
        )));
    }

    let expire = u32::from_be_bytes([e0, e1, e2, e3]);

    Ok(Session {
        expire: UNIX_EPOCH + Duration::from_secs(u64::from(expire)),
        user_login: Login(name.to_vec()),
        token: [0; SESSION_TOKEN_LEN],
        user_id: UserId::default(),
    })
}

/// The reverse of [`decode_session`].  As in the original, the seconds and the
/// length are cut to the size of their fields.
pub fn encode_session(session: &Session) -> Vec<u8> {
    let secs = session
        .expire
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let name = &session.user_login.0;

    let mut out = Vec::with_capacity(6 + name.len());
    out.extend((secs as u32).to_be_bytes());
    out.extend((name.len() as u16).to_be_bytes());
    out.extend(name);

    out
}
