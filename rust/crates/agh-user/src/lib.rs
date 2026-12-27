//! `internal/aghuser`: web users and their sessions.

mod db;
mod password;
mod session;

use std::fmt;

pub use db::{Db, DefaultDb};
pub use password::{DefaultPassword, HashError, Password, hash_password};
pub use session::{
    Clock, DefaultSessionStorage, SESSION_TOKEN_LEN, Session, SessionStorage, SessionStorageConfig,
    SessionToken, SystemClock, decode_session, encode_session, new_session_token,
};

/// The login of a web user.  It is bytes, as a Go string is.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Login(pub Vec<u8>);

impl Login {
    /// `NewLogin`: the login must not be empty.
    pub fn new(s: impl Into<Vec<u8>>) -> Result<Self, agh_base::Error> {
        let s = s.into();
        if s.is_empty() {
            return Err(agh_base::Error::msg("empty value"));
        }

        Ok(Self(s))
    }
}

impl From<&str> for Login {
    fn from(s: &str) -> Self {
        Self(s.as_bytes().to_vec())
    }
}

impl fmt::Display for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        String::from_utf8_lossy(&self.0).fmt(f)
    }
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&String::from_utf8_lossy(&self.0), f)
    }
}

/// The unique ID of a web user, a UUID.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UserId(pub [u8; 16]);

impl UserId {
    /// `NewUserID`: a version 7 UUID.
    pub fn new() -> Self {
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let mut id: [u8; 16] = random();
        id[..6].copy_from_slice(&millis.to_be_bytes()[2..]);
        id[6] = 0x70 | (id[6] & 0x0f);
        id[8] = 0x80 | (id[8] & 0x3f);

        Self(id)
    }
}

/// Cryptographically secure random bytes.  Go crashes if there are none.
fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut out).expect("the system has a source of random bytes");

    out
}

/// A web user.
#[derive(Clone)]
pub struct User {
    pub password: std::sync::Arc<dyn Password>,
    pub login: Login,
    pub id: UserId,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("login", &self.login)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}
