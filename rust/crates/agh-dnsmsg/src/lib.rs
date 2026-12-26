//! The DNS message codec of `github.com/miekg/dns` v1.1.74, as used by AdGuard
//! Home, with the same wire bytes, text, and error messages.
//!
//! Names and strings are bytes in presentation form, with the escapes of zone
//! files.  The zone file parser is not ported: no caller uses it.

mod edns;
mod encoding;
mod error;
mod msg;
mod name;
mod rdata;
mod record;
mod svcb;
mod tables;
mod wire;

pub use edns::*;
pub use error::Error;
pub use msg::{DEFAULT_MSG_SIZE, MAX_MSG_SIZE, MIN_MSG_SIZE, Msg, new_id};
pub use name::{Name, fqdn, is_fqdn};
pub use rdata::{AplPrefix, RData, Soa, Svcb, Value};
pub use record::{Question, Record};
pub use svcb::*;
pub use tables::*;
