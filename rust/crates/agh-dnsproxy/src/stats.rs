//! `proxy.QueryStatistics`: what each upstream did for one request.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use agh_dnsmsg::Msg;

use crate::{Exchange, Upstream};

/// One upstream of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamStatistics {
    pub address: Arc<str>,
    /// Zero if the upstream was not asked or the answer came from the cache.
    pub duration: Duration,
    /// The text of the lookup error.
    pub error: Option<String>,
    /// The answer came from the cache; `address` is who gave it then.
    pub cached: bool,
}

/// The upstreams and the fallbacks of a request, as dnsproxy reports them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryStatistics {
    pub main: Vec<UpstreamStatistics>,
    pub fallback: Vec<UpstreamStatistics>,
}

impl QueryStatistics {
    pub(crate) fn cached(address: Arc<str>) -> Self {
        Self {
            main: vec![UpstreamStatistics {
                address,
                duration: Duration::ZERO,
                error: None,
                cached: true,
            }],
            fallback: Vec::new(),
        }
    }
}

/// An upstream that notes how its one exchange went.
pub(crate) struct Measured {
    pub(crate) inner: Arc<dyn Upstream>,
    outcome: OnceLock<(Duration, Option<String>)>,
}

impl Measured {
    pub(crate) fn wrap(upstreams: &[Arc<dyn Upstream>]) -> Wrapped {
        let measured: Vec<_> = upstreams
            .iter()
            .map(|inner| {
                Arc::new(Self {
                    inner: inner.clone(),
                    outcome: OnceLock::new(),
                })
            })
            .collect();
        let shared = measured
            .iter()
            .map(|upstream| upstream.clone() as Arc<dyn Upstream>)
            .collect();
        Wrapped { measured, shared }
    }

    fn statistics(&self) -> UpstreamStatistics {
        let (duration, error) = self.outcome.get().cloned().unwrap_or_default();
        UpstreamStatistics {
            address: self.inner.address().into(),
            duration,
            error,
            cached: false,
        }
    }
}

impl Upstream for Measured {
    fn address(&self) -> &str {
        self.inner.address()
    }

    fn exchange<'a>(&'a self, request: &'a Msg) -> Exchange<'a> {
        Box::pin(async move {
            let started = Instant::now();
            let result = self.inner.exchange(request).await;
            let error = result.as_ref().err().map(ToString::to_string);
            // Another exchange of the same wrapper cannot happen.
            let _ = self.outcome.set((started.elapsed(), error));
            result
        })
    }
}

/// A list of upstreams and the measuring wrappers around them.
pub(crate) struct Wrapped {
    measured: Vec<Arc<Measured>>,
    pub(crate) shared: Vec<Arc<dyn Upstream>>,
}

impl Wrapped {
    pub(crate) fn all(&self) -> Vec<UpstreamStatistics> {
        self.measured.iter().map(|m| m.statistics()).collect()
    }

    /// The wrapper that `resolver`, one of `shared`, stands for.
    pub(crate) fn find(&self, resolver: &Arc<dyn Upstream>) -> Option<&Measured> {
        let wanted = Arc::as_ptr(resolver).cast::<()>();
        self.measured
            .iter()
            .find(|m| Arc::as_ptr(m).cast::<()>() == wanted)
            .map(|m| &**m)
    }

    pub(crate) fn one(upstream: &Measured) -> Vec<UpstreamStatistics> {
        vec![upstream.statistics()]
    }
}
