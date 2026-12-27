//! The in-memory database of web users.

use std::collections::HashMap;

use agh_base::Error;
use parking_lot::Mutex;

use crate::{Login, User, UserId};

/// Interaction with the information about users.
pub trait Db: Send + Sync {
    /// All users sorted by login.
    fn all(&self) -> Vec<User>;

    /// The user with the login, if any.
    fn by_login(&self, login: &Login) -> Option<User>;

    /// The user with the ID, if any.
    fn by_uuid(&self, id: UserId) -> Option<User>;

    /// Adds a user.  Neither the ID nor the login may be taken.
    fn create(&self, user: User) -> Result<(), Error>;
}

#[derive(Default)]
struct Users {
    ids: HashMap<Login, UserId>,
    users: HashMap<UserId, User>,
}

/// The default [`Db`].
#[derive(Default)]
pub struct DefaultDb {
    inner: Mutex<Users>,
}

impl DefaultDb {
    /// An empty database.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Db for DefaultDb {
    fn all(&self) -> Vec<User> {
        let mut all: Vec<User> = self.inner.lock().users.values().cloned().collect();
        all.sort_by(|a, b| a.login.cmp(&b.login));

        all
    }

    fn by_login(&self, login: &Login) -> Option<User> {
        let inner = self.inner.lock();

        inner
            .ids
            .get(login)
            .and_then(|id| inner.users.get(id))
            .cloned()
    }

    fn by_uuid(&self, id: UserId) -> Option<User> {
        self.inner.lock().users.get(&id).cloned()
    }

    fn create(&self, user: User) -> Result<(), Error> {
        let mut inner = self.inner.lock();
        if user.id == UserId::default() {
            return Err(Error::msg("userid: empty value"));
        }
        if inner.users.contains_key(&user.id) {
            return Err(Error::msg("userid: duplicated value"));
        }
        if inner.ids.contains_key(&user.login) {
            return Err(Error::msg("login: duplicated value"));
        }

        inner.ids.insert(user.login.clone(), user.id);
        inner.users.insert(user.id, user);

        Ok(())
    }
}
