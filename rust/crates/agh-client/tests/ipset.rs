use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use agh_base::Error;
use agh_client::ipset::{
    IpSetBackend, IpSetFamily, IpSetManager, IpSetProperties, new_system_ipset_manager,
    parse_config_line,
};

#[derive(Debug, PartialEq, Eq)]
struct AddCall {
    set_name: String,
    ips: Vec<IpAddr>,
}

struct FakeBackend {
    sets: Vec<IpSetProperties>,
    header_result: Option<IpSetProperties>,
    calls: Arc<Mutex<Vec<AddCall>>>,
    close_count: Arc<AtomicUsize>,
}

impl IpSetBackend for FakeBackend {
    fn list_all(&self) -> Result<Vec<IpSetProperties>, Error> {
        Ok(self.sets.clone())
    }

    fn header(&self, _name: &str) -> Result<Option<IpSetProperties>, Error> {
        Ok(self.header_result.clone())
    }

    fn add(&self, set: &IpSetProperties, ips: &[IpAddr]) -> Result<(), Error> {
        self.calls
            .lock()
            .map_err(|_| Error::msg("poisoned test lock"))?
            .push(AddCall {
                set_name: set.name.clone(),
                ips: ips.to_vec(),
            });
        Ok(())
    }

    fn close(&self) -> Result<(), Error> {
        self.close_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn properties(name: &str, family: IpSetFamily, is_persistent: bool) -> IpSetProperties {
    IpSetProperties {
        name: name.to_owned(),
        type_name: "hash:ip".to_owned(),
        family: Some(family),
        is_persistent,
    }
}

#[test]
fn manager_add_routes_ipv4_and_ipv6_like_go_test_manager_add() -> Result<(), Error> {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let close_count = Arc::new(AtomicUsize::new(0));
    let lines = vec![
        "example.com,example.net/ipv4set".to_owned(),
        "example.org,example.biz/ipv6set".to_owned(),
    ];
    let manager = IpSetManager::new(&lines, || {
        Ok(FakeBackend {
            sets: vec![
                properties("ipv4set", IpSetFamily::Ipv4, false),
                properties("ipv6set", IpSetFamily::Ipv6, false),
            ],
            header_result: None,
            calls: Arc::clone(&calls),
            close_count: Arc::clone(&close_count),
        })
    })?
    .ok_or_else(|| Error::msg("configured manager was empty"))?;

    let ip4 = "1.2.3.4"
        .parse()
        .map_err(|err| Error::msg(format!("IPv4: {err}")))?;
    let ip6 = "1234::5678"
        .parse()
        .map_err(|err| Error::msg(format!("IPv6: {err}")))?;
    let (added4, result4) = manager.add("example.net", &[ip4], &[]);
    result4?;
    let (added6, result6) = manager.add("example.biz", &[], &[ip6]);
    result6?;
    assert_eq!(added4, 1);
    assert_eq!(added6, 1);
    manager.close()?;

    let got = calls.lock().map_err(|_| Error::msg("poisoned test lock"))?;
    assert_eq!(
        *got,
        [
            AddCall {
                set_name: "ipv4set".to_owned(),
                ips: vec![ip4],
            },
            AddCall {
                set_name: "ipv6set".to_owned(),
                ips: vec![ip6],
            },
        ]
    );
    assert_eq!(close_count.load(Ordering::Relaxed), 1);

    Ok(())
}

#[test]
fn manager_matches_subdomain_then_catchall_and_deduplicates_persistent_sets() -> Result<(), Error> {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let lines = vec!["example.com/specific".to_owned(), "/catchall".to_owned()];
    let manager = IpSetManager::new(&lines, || {
        Ok(FakeBackend {
            sets: vec![
                properties("specific", IpSetFamily::Ipv4, true),
                properties("catchall", IpSetFamily::Ipv4, true),
            ],
            header_result: None,
            calls: Arc::clone(&calls),
            close_count: Arc::new(AtomicUsize::new(0)),
        })
    })?
    .ok_or_else(|| Error::msg("configured manager was empty"))?;

    let ip = "192.0.2.1"
        .parse()
        .map_err(|err| Error::msg(format!("IPv4: {err}")))?;
    let (specific, specific_result) = manager.add("www.example.com", &[ip], &[]);
    specific_result?;
    let (catchall, catchall_result) = manager.add("unmatched.test", &[ip], &[]);
    catchall_result?;
    let (duplicate, duplicate_result) = manager.add("other.example.com", &[ip], &[]);
    duplicate_result?;
    assert_eq!(specific, 1);
    assert_eq!(catchall, 1);
    assert_eq!(duplicate, 0);

    let got = calls.lock().map_err(|_| Error::msg("poisoned test lock"))?;
    assert_eq!(
        *got,
        [
            AddCall {
                set_name: "specific".to_owned(),
                ips: vec![ip],
            },
            AddCall {
                set_name: "catchall".to_owned(),
                ips: vec![ip],
            },
        ]
    );

    Ok(())
}

#[test]
fn manager_uses_header_family_when_list_omits_it_like_go() -> Result<(), Error> {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let lines = vec!["example.org/fallback".to_owned()];
    let manager = IpSetManager::new(&lines, || {
        Ok(FakeBackend {
            sets: vec![IpSetProperties {
                name: "fallback".to_owned(),
                type_name: "hash:ip".to_owned(),
                family: None,
                is_persistent: true,
            }],
            header_result: Some(IpSetProperties {
                name: "fallback".to_owned(),
                type_name: "hash:net".to_owned(),
                family: Some(IpSetFamily::Ipv6),
                is_persistent: false,
            }),
            calls: Arc::clone(&calls),
            close_count: Arc::new(AtomicUsize::new(0)),
        })
    })?
    .ok_or_else(|| Error::msg("configured manager was empty"))?;

    let ip6 = "2001:db8::1"
        .parse()
        .map_err(|err| Error::msg(format!("IPv6: {err}")))?;
    let (first, first_result) = manager.add("example.org", &[], &[ip6]);
    first_result?;
    let (second, second_result) = manager.add("example.org", &[], &[ip6]);
    second_result?;
    assert_eq!((first, second), (1, 1));
    assert_eq!(
        *calls.lock().map_err(|_| Error::msg("poisoned test lock"))?,
        [
            AddCall {
                set_name: "fallback".to_owned(),
                ips: vec![ip6],
            },
            AddCall {
                set_name: "fallback".to_owned(),
                ips: vec![ip6],
            },
        ]
    );
    Ok(())
}

#[test]
fn system_manager_skips_empty_configuration_without_opening_netfilter() -> Result<(), Error> {
    assert!(new_system_ipset_manager(&[])?.is_none());
    Ok(())
}

#[cfg(not(target_os = "linux"))]
#[test]
fn system_manager_reports_unsupported_on_non_linux() -> Result<(), Error> {
    let lines = vec!["example.org/fallback".to_owned()];
    let err = new_system_ipset_manager(&lines)
        .err()
        .ok_or_else(|| Error::msg("non-Linux IPSET unexpectedly initialized"))?;
    assert!(err.is(agh_base::error::ERR_UNSUPPORTED));
    let goos = match std::env::consts::OS {
        "macos" => "darwin",
        "wasi" => "wasip1",
        other => other,
    };
    assert_eq!(
        err.to_string(),
        format!("ipset: not supported on {goos}: unsupported operation")
    );
    Ok(())
}

#[test]
fn config_line_trims_and_lowercases_hosts_like_go() -> Result<(), Error> {
    let (hosts, names) = parse_config_line(" EXAMPLE.COM, Sub.Example / v4set, v6set ")?;
    assert_eq!(hosts, ["example.com", "sub.example"]);
    assert_eq!(names, ["v4set", "v6set"]);

    assert_eq!(
        parse_config_line("example.com/v4set/extra")
            .err()
            .map(|err| err.to_string()),
        Some("invalid value \"example.com/v4set/extra\": expected one slash".to_owned())
    );
    assert_eq!(
        parse_config_line("example.com/v4set,")
            .err()
            .map(|err| err.to_string()),
        Some("invalid value \"example.com/v4set,\": empty ipset name".to_owned())
    );
    assert_eq!(
        parse_config_line("example.com/")
            .err()
            .map(|err| err.to_string()),
        Some("invalid value \"example.com/\": empty ipset name".to_owned())
    );

    Ok(())
}
