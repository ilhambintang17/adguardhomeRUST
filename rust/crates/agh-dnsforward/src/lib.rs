//! The DNS request pipeline of AdGuard Home, `internal/dnsforward`.

mod access;
mod adapters;
mod clientid;
mod deps;
mod msg;
mod rewrite;
mod server;

pub use access::{Access, validate_access_lists, validate_client_id};
pub use adapters::{ClientAddrProc, ClientStorage, system_ipset};
pub use clientid::{ServerName, Transport, client_id, client_id_from_server_name};
pub use deps::*;
pub use msg::{Messages, reply, reply_compressed};
pub use rewrite::rewrite_response;
pub use server::{Config, Outcome, Parts, Query, Server, normalize_domain};
