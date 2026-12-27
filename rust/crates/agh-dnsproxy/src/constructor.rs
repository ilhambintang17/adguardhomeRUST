//! `proxy.MessageConstructor`: the answers the proxy builds itself.

use agh_dnsmsg::{
    Msg, RCODE_FORMAT_ERROR, RCODE_NAME_ERROR, RCODE_NOT_IMPLEMENTED, RCODE_SERVER_FAILURE,
};

/// Lets the application shape the proxy's own answers. The provided methods are
/// those of `dnsmsg.DefaultMessageConstructor`.
pub trait MessageConstructor: Send + Sync {
    /// The answer for a private reverse name that may not be resolved.
    fn nxdomain(&self, request: &Msg) -> Msg {
        reply(request, RCODE_NAME_ERROR)
    }

    /// The answer when no upstream gave one.
    fn servfail(&self, request: &Msg) -> Msg {
        reply(request, RCODE_SERVER_FAILURE)
    }

    /// The answer to a refused ANY query.
    fn not_implemented(&self, request: &Msg) -> Msg {
        let mut response = reply(request, RCODE_NOT_IMPLEMENTED);
        // Without EDNS the client would take it that EDNS is not supported.
        response.set_edns0(1452, false);
        response
    }

    /// The answer to a request that cannot be parsed or has not one question.
    /// `request` may be parsed only in part.
    fn format_error(&self, request: &Msg) -> Msg {
        reply(request, RCODE_FORMAT_ERROR)
    }
}

pub(crate) struct DefaultMessages;

impl MessageConstructor for DefaultMessages {}

fn reply(request: &Msg, code: u16) -> Msg {
    let mut response = Msg {
        recursion_available: true,
        ..Msg::default()
    };
    response.set_rcode(request, code);
    response
}
