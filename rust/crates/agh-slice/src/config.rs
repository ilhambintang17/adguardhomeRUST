//! The part of `AdGuardHome.yaml` that the slice reads. The defaults are those
//! of `goslice`: a missing key is zero, false, or empty.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use saphyr::{LoadableYamlNode, Yaml};

use crate::Error;

pub(crate) struct Config {
    pub(crate) hosts: Vec<IpAddr>,
    pub(crate) port: u16,
    pub(crate) upstreams: Vec<String>,
    /// Zero disables the cache.
    pub(crate) cache_size: usize,
    pub(crate) tls: Option<Tls>,
    /// IDs of the enabled filter lists.
    pub(crate) filters: Vec<u64>,
    /// IDs of the enabled allowlists.
    pub(crate) allow_filters: Vec<u64>,
    pub(crate) filtering: bool,
    pub(crate) blocked_response_ttl: u32,
}

pub(crate) struct Tls {
    pub(crate) port_https: u16,
    pub(crate) port_dns_over_tls: u16,
    pub(crate) certificate: PathBuf,
    pub(crate) private_key: PathBuf,
}

/// dnsproxy's cache size when the cache is on and no size is given.
const DEFAULT_CACHE_SIZE: usize = 64 * 1024;

fn get<'a, 'y>(node: Option<&'a Yaml<'y>>, key: &str) -> Option<&'a Yaml<'y>> {
    node?.as_mapping_get(key).filter(|value| !value.is_null())
}

fn flag(node: Option<&Yaml>, key: &str) -> Result<bool, Error> {
    get(node, key).map_or(Ok(false), |v| {
        v.as_bool()
            .ok_or_else(|| format!("{key}: expected a boolean").into())
    })
}

fn number<T: TryFrom<i64> + Default>(node: Option<&Yaml>, key: &str) -> Result<T, Error> {
    get(node, key).map_or(Ok(T::default()), |v| {
        v.as_integer()
            .and_then(|n| T::try_from(n).ok())
            .ok_or_else(|| format!("{key}: expected a number in range").into())
    })
}

fn text<'a>(node: Option<&'a Yaml>, key: &str) -> Result<&'a str, Error> {
    get(node, key).map_or(Ok(""), |v| {
        v.as_str()
            .ok_or_else(|| format!("{key}: expected a string").into())
    })
}

fn list<'a, 'y>(node: Option<&'a Yaml<'y>>, key: &str) -> Result<&'a [Yaml<'y>], Error> {
    get(node, key).map_or(Ok(&[]), |v| {
        v.as_sequence()
            .map(Vec::as_slice)
            .ok_or_else(|| format!("{key}: expected a list").into())
    })
}

fn strings(node: Option<&Yaml>, key: &str) -> Result<Vec<String>, Error> {
    list(node, key)?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{key}: expected strings").into())
        })
        .collect()
}

fn enabled_ids(root: Option<&Yaml>, key: &str) -> Result<Vec<u64>, Error> {
    let mut ids = Vec::new();
    for filter in list(root, key)? {
        if flag(Some(filter), "enabled")? {
            ids.push(number(Some(filter), "id")?);
        }
    }
    Ok(ids)
}

impl Config {
    pub(crate) fn parse(source: &str) -> Result<Self, Error> {
        let documents = Yaml::load_from_str(source)?;
        let root = documents.first();
        let dns = get(root, "dns");
        let tls = get(root, "tls");
        let filtering = get(root, "filtering");

        let mut hosts = Vec::new();
        for host in strings(dns, "bind_hosts")? {
            hosts.push(host.parse()?);
        }
        if hosts.is_empty() {
            hosts.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        let cache_size = if flag(dns, "cache_enabled")? {
            match number(dns, "cache_size")? {
                0 => DEFAULT_CACHE_SIZE,
                size => size,
            }
        } else {
            0
        };
        // The slice has only the default mode; another would be answered
        // wrongly.
        let mode = text(filtering, "blocking_mode")?;
        if !matches!(mode, "" | "default") {
            return Err(format!("blocking_mode: {mode:?} is not supported").into());
        }
        let tls = if flag(tls, "enabled")? {
            Some(Tls {
                port_https: number(tls, "port_https")?,
                port_dns_over_tls: number(tls, "port_dns_over_tls")?,
                certificate: text(tls, "certificate_path")?.into(),
                private_key: text(tls, "private_key_path")?.into(),
            })
        } else {
            None
        };

        Ok(Self {
            hosts,
            port: number(dns, "port")?,
            upstreams: strings(dns, "upstream_dns")?,
            cache_size,
            tls,
            filters: enabled_ids(root, "filters")?,
            allow_filters: enabled_ids(root, "whitelist_filters")?,
            filtering: flag(filtering, "protection_enabled")?
                && flag(filtering, "filtering_enabled")?,
            blocked_response_ttl: number(filtering, "blocked_response_ttl")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn reads_the_slice_keys() {
        let config = Config::parse(
            "dns: {bind_hosts: [127.0.0.1], port: 5300, upstream_dns: ['127.0.0.1:5301'], \
             cache_enabled: true}\n\
             tls: {enabled: true, port_https: 8443, port_dns_over_tls: 8853}\n\
             filters: [{enabled: true, id: 3}, {enabled: false, id: 4}]\n\
             whitelist_filters: [{enabled: true, id: 5}]\n\
             filtering: {protection_enabled: true, filtering_enabled: true}\nusers: []\n",
        )
        .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(config.port, 5300);
        assert_eq!(config.upstreams, ["127.0.0.1:5301"]);
        assert_eq!(config.cache_size, 64 * 1024);
        assert_eq!(config.filters, [3]);
        assert_eq!(config.allow_filters, [5]);
        assert!(config.filtering);
        assert_eq!(config.tls.map(|t| t.port_dns_over_tls), Some(8853));
    }

    #[test]
    fn rejects_wrong_types() {
        for bad in [
            "dns: {port: x}",
            "dns: {port: 70000}",
            "filters: 1",
            "dns: [",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
    }
}
