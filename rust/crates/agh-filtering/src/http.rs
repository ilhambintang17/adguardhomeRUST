//! The HTTP client that downloads filter lists.  The web server side provides
//! it, because in AdGuard Home it dials through the DNS server, honours the
//! proxy settings, and uses the TLS manager.

use std::future::Future;
use std::pin::Pin;

/// A future of the client.  Errors are the whole message of the client, as
/// Go's `*url.Error`, for example `Get "http://…": dial tcp: …`.
pub type HttpFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, agh_base::Error>> + Send + 'a>>;

/// A `GET` client that follows redirects.
pub trait HttpClient: Send + Sync {
    fn get<'a>(&'a self, url: &'a str) -> HttpFuture<'a, HttpResponse>;
}

/// The response to a request.
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    pub body: Box<dyn HttpBody>,
}

/// The body of a response, read in chunks.
pub trait HttpBody: Send {
    /// The next chunk, or `None` at the end.
    fn chunk(&mut self) -> HttpFuture<'_, Option<Vec<u8>>>;
}

/// A body that is already in memory.
impl HttpBody for Option<Vec<u8>> {
    fn chunk(&mut self) -> HttpFuture<'_, Option<Vec<u8>>> {
        let chunk = self.take();

        Box::pin(async move { Ok(chunk) })
    }
}
