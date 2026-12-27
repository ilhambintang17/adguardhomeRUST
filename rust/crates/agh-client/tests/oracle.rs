#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use agh_base::{Error, netip::Addr};
use agh_client::{
    DhcpMacByIp, FindParams, PersistentClient, Storage,
    runtime::{RuntimeIndex, Source},
    whois::{Resolver, ResolverConfig, WhoisDialer, WhoisInfo},
};
use serde_json::{Value, json};

const CASES: &str = include_str!("../../../oracle/client/cases.jsonl");
const GOLDENS: &str = include_str!("../../../oracle/client/golden.jsonl");

#[derive(Default)]
struct Leases(HashMap<Addr, Vec<u8>>);

impl DhcpMacByIp for Leases {
    fn mac_by_ip(&self, ip: &Addr) -> Option<Vec<u8>> {
        self.0.get(ip).cloned()
    }
}

struct ReplyDialer {
    replies: Mutex<VecDeque<Vec<u8>>>,
    dialed: Mutex<Vec<String>>,
}

impl ReplyDialer {
    fn new(replies: &[Value]) -> Self {
        Self {
            replies: Mutex::new(
                replies
                    .iter()
                    .map(|reply| reply.as_str().unwrap().as_bytes().to_vec())
                    .collect(),
            ),
            dialed: Mutex::new(Vec::new()),
        }
    }
}

impl WhoisDialer for ReplyDialer {
    fn query(
        &self,
        server_addr: &str,
        _target: &str,
        _timeout: Duration,
        _max_read_size: usize,
    ) -> Result<Vec<u8>, Error> {
        self.dialed.lock().unwrap().push(server_addr.to_owned());
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| Error::msg("WHOIS fixture has no reply for this query"))
    }
}

fn parse_rows(input: &str) -> Result<Vec<Value>, serde_json::Error> {
    input.lines().map(serde_json::from_str).collect()
}

fn next_uid(counter: &mut u64) -> String {
    *counter += 1;
    format!("00000000-0000-7000-8000-{:012}", *counter)
}

fn make_client(input: &Value, counter: &mut u64) -> Result<PersistentClient, Error> {
    let uid = match input
        .get("uid")
        .and_then(Value::as_str)
        .filter(|uid| !uid.is_empty())
    {
        Some(uid) => uid.to_owned(),
        None => next_uid(counter),
    };
    let mut client = PersistentClient::new(input["name"].as_str().unwrap(), uid);
    let ids = input
        .get("ids")
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .map(|id| id.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    client.set_ids(ids)?;

    Ok(client)
}

fn mac_bytes(value: &str) -> Result<Vec<u8>, Error> {
    value
        .split(':')
        .map(|part| {
            u8::from_str_radix(part, 16)
                .map_err(|err| Error::msg(format!("invalid MAC fixture {value:?}: {err}")))
        })
        .collect()
}

fn client_projection(client: Option<&PersistentClient>) -> Value {
    client.map_or(Value::Null, |client| {
        json!({
            "name": client.name(),
            "uid": client.uid(),
            "ids": client.identifiers(),
        })
    })
}

fn expected_client_projection(client: &Value) -> Value {
    if client.is_null() {
        Value::Null
    } else {
        json!({
            "name": client["name"],
            "uid": client["uid"],
            "ids": client["ids"],
        })
    }
}

fn find_id<'a>(storage: &'a Storage, id: &str, leases: &Leases) -> Option<&'a PersistentClient> {
    if let Ok(ip) = Addr::parse(id) {
        storage.find_with_dhcp(
            FindParams {
                remote_ip: Some(&ip),
                ..FindParams::default()
            },
            leases,
        )
    } else {
        storage.find_by_id(id)
    }
}

fn whois_result(step: &Value) -> Value {
    let replies = step["whois_replies"].as_array().unwrap();
    let dialer = Arc::new(ReplyDialer::new(replies));
    let resolver = Resolver::new(
        ResolverConfig {
            server_addr: "stub.whois.test".to_owned(),
            port: 43,
            timeout: Duration::from_secs(1),
            max_conn_read_size: 4096,
            max_redirects: 3,
            cache_size: 16,
            max_info_len: 64,
            cache_ttl: Duration::from_secs(60),
        },
        dialer.clone(),
    );
    let ip = Addr::parse(step["ip"].as_str().unwrap()).unwrap();
    let (info, changed) = resolver.process_at(&ip, Instant::now());
    let info = info.map_or(Value::Null, |info: WhoisInfo| {
        let mut fields = serde_json::Map::new();
        for (name, value) in [
            ("city", info.city),
            ("country", info.country),
            ("orgname", info.orgname),
        ] {
            if !value.is_empty() {
                fields.insert(name.to_owned(), Value::String(value));
            }
        }
        Value::Object(fields)
    });

    json!({
        "info": info,
        "changed": changed,
        "dialed": dialer.dialed.lock().unwrap().clone(),
    })
}

fn assert_runtime_matches(
    input: &Value,
    expected: &Value,
    runtime: &RuntimeIndex,
) -> Result<(), Error> {
    let mut input_ips = HashSet::new();
    for lease in input
        .get("dhcp_leases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        input_ips.insert(Addr::parse(lease["ip"].as_str().unwrap())?);
    }
    for neighbor in input
        .get("arp_neighbors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        input_ips.insert(Addr::parse(neighbor["ip"].as_str().unwrap())?);
    }

    let expected_rows = expected.as_array().cloned().unwrap_or_default();
    assert_eq!(
        expected_rows.len(),
        input_ips.len(),
        "Go runtime output does not cover the fixture's runtime input"
    );
    for row in expected_rows {
        let ip = Addr::parse(row["ip"].as_str().unwrap())?;
        let client = runtime
            .client(&ip)
            .expect("fixture runtime address missing");
        let (source, host) = client.info();
        assert_eq!(
            source.as_str(),
            row["source"].as_str().unwrap(),
            "runtime source for {ip}"
        );
        assert_eq!(host, row["host"].as_str().unwrap(), "runtime host for {ip}");
    }

    Ok(())
}

fn run_representable_steps(input: &Value, expected: &Value) -> Result<(), Error> {
    let payload = &input["client"];
    let case_id = input["case_id"].as_str().unwrap();
    let mut uid_counter = 0;
    let mut storage = Storage::default();
    for client_input in payload
        .get("initial_clients")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        storage.add(make_client(client_input, &mut uid_counter)?)?;
    }

    let mut leases = Leases::default();
    let mut runtime = RuntimeIndex::default();
    for lease in payload
        .get("dhcp_leases")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let ip = Addr::parse(lease["ip"].as_str().unwrap())?;
        leases
            .0
            .insert(ip.clone(), mac_bytes(lease["mac"].as_str().unwrap())?);
        runtime.set_info(
            ip,
            Source::Dhcp,
            vec![lease["hostname"].as_str().unwrap().to_owned()],
        );
    }
    for neighbor in payload
        .get("arp_neighbors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        runtime.set_info(
            Addr::parse(neighbor["ip"].as_str().unwrap())?,
            Source::Arp,
            vec![neighbor["name"].as_str().unwrap().to_owned()],
        );
    }

    let steps = payload["steps"].as_array().unwrap();
    let expected_steps = expected["steps"].as_array().unwrap();
    assert_eq!(steps.len(), expected_steps.len(), "{case_id}: step count");
    let mut excluded_filtering_steps = 0;
    for (index, (step, want)) in steps.iter().zip(expected_steps).enumerate() {
        match step["op"].as_str().unwrap() {
            "find" => {
                let got =
                    client_projection(find_id(&storage, step["id"].as_str().unwrap(), &leases));
                assert_eq!(
                    got,
                    expected_client_projection(&want["ok"]),
                    "{case_id} step {index} find"
                );
            }
            "find_loose" => {
                let ip = Addr::parse(step["ip"].as_str().unwrap())?;
                let client_id = step["client_id"].as_str().unwrap_or("");
                let got = client_projection(storage.find_loose_with_dhcp(&ip, client_id, &leases));
                assert_eq!(
                    got,
                    expected_client_projection(&want["ok"]),
                    "{case_id} step {index} find_loose"
                );
            }
            "add" => {
                let client = make_client(&step["client"], &mut uid_counter)?;
                let got = storage.add(client);
                if let Some(want_error) = want["err"].as_str() {
                    let want_error = want_error
                        .strip_prefix("adding client: ")
                        .unwrap_or(want_error);
                    assert_eq!(
                        got.unwrap_err().to_string(),
                        want_error,
                        "{case_id} step {index} add error"
                    );
                } else {
                    got?;
                    assert_eq!(want["ok"], json!(true), "{case_id} step {index} add");
                }
            }
            "update" => {
                let client = make_client(&step["client"], &mut uid_counter)?;
                storage.update(step["target_name"].as_str().unwrap(), client)?;
                assert_eq!(want["ok"], json!(true), "{case_id} step {index} update");
            }
            "remove_by_name" => {
                let removed = storage.remove_by_name(step["target_name"].as_str().unwrap());
                assert_eq!(want["ok"], json!(removed), "{case_id} step {index} remove");
            }
            "whois_parse" => {
                assert_eq!(
                    whois_result(step),
                    want["ok"],
                    "{case_id} step {index} WHOIS"
                );
            }
            // Settings projection belongs to filtering/config APIs, which
            // agh-client does not expose. Keep this explicit instead of
            // silently treating it as covered by storage tests.
            "apply_filtering" => {
                assert!(want.get("ok").is_some(), "{case_id} step {index} golden");
                excluded_filtering_steps += 1;
            }
            op => panic!("unsupported fixture operation {op:?} in {case_id}"),
        }
    }

    assert_runtime_matches(payload, &expected["runtime"], &runtime)?;
    let actual_clients = storage
        .range_by_name()
        .map(|client| client_projection(Some(client)))
        .collect::<Vec<_>>();
    let expected_clients = expected["persistent"]
        .as_array()
        .into_iter()
        .flatten()
        .map(expected_client_projection)
        .collect::<Vec<_>>();
    assert_eq!(
        actual_clients, expected_clients,
        "{case_id} persistent clients"
    );

    if case_id == "persistent_mutations_and_conflict" {
        assert_eq!(excluded_filtering_steps, 1);
    } else if case_id == "dhcp_arp_runtime_and_filtering" {
        assert_eq!(excluded_filtering_steps, 2);
    } else if case_id == "cidr_client_filtering" {
        assert_eq!(excluded_filtering_steps, 3);
    } else {
        assert_eq!(excluded_filtering_steps, 0);
    }

    Ok(())
}

#[test]
fn representable_golden_client_cases_match_public_api() -> Result<(), Box<dyn std::error::Error>> {
    let cases = parse_rows(CASES)?;
    let goldens = parse_rows(GOLDENS)?;
    assert_eq!(cases.len(), 5, "client oracle case count");
    assert_eq!(cases.len(), goldens.len(), "client case/golden line count");

    for (input, expected) in cases.iter().zip(&goldens) {
        assert_eq!(input["op"], "client_script");
        run_representable_steps(input, expected)?;
    }

    Ok(())
}
