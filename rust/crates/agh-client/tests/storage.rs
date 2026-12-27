use agh_base::{
    Error,
    netip::{Addr, Prefix},
};
use agh_client::{ClientDhcp, FindParams, PersistentClient, Storage, StorageConfig};

mod replay;

fn new_storage() -> Result<Storage, Error> {
    Storage::new(StorageConfig::new(std::sync::Arc::new(replay::Factory)))
}

fn with_dhcp(ip: &Addr, mac: Vec<u8>) -> Result<Storage, Error> {
    let mut config = StorageConfig::new(std::sync::Arc::new(replay::Factory));
    config.dhcp = std::sync::Arc::new(StaticDhcp {
        ip: ip.clone(),
        mac,
    });
    Storage::new(config)
}

fn name(client: Option<PersistentClient>) -> Option<String> {
    client.map(|c| c.name().to_owned())
}

fn by_ip(ip: &Addr) -> FindParams {
    FindParams {
        remote_ip: Some(ip.clone()),
        ..FindParams::default()
    }
}

#[test]
fn add_conflict_update_and_remove_match_go_storage() -> Result<(), Error> {
    let storage = new_storage()?;
    let mut original = PersistentClient::new("kid-tablet", "uid-kid");
    original.set_ids(["kid-id", "192.0.2.10"])?;
    storage.add(original)?;

    let mut duplicate = PersistentClient::new("other", "uid-other");
    duplicate.set_ids(["192.0.2.10"])?;
    assert!(storage.add(duplicate).is_err());

    let mut update = PersistentClient::new("kid-updated", "");
    update.set_ids(["kid-new-id", "192.0.2.11"])?;
    storage.update("kid-tablet", update)?;

    assert!(storage.find(&by_ip(&Addr::parse("192.0.2.10")?)).is_none());
    let found = storage.find(&FindParams::parse("kid-new-id")?);
    assert_eq!(
        found.as_ref().map(PersistentClient::name),
        Some("kid-updated")
    );
    assert_eq!(found.as_ref().map(PersistentClient::uid), Some("uid-kid"));

    assert!(storage.remove_by_name("kid-updated"));
    assert!(!storage.remove_by_name("kid-updated"));
    assert_eq!(storage.size(), 0);

    Ok(())
}

#[test]
fn find_ip_uses_longest_subnet_and_find_params_priority() -> Result<(), Error> {
    let storage = new_storage()?;
    let mut broad = PersistentClient::new("broad", "uid-broad");
    broad.set_ids(["192.0.2.0/24", "shared-id"])?;
    storage.add(broad)?;
    let mut narrow = PersistentClient::new("narrow", "uid-narrow");
    narrow.set_ids(["192.0.2.128/25", "narrow-id"])?;
    storage.add(narrow)?;

    let remote_ip = Addr::parse("192.0.2.200")?;
    let found = storage.find(&FindParams {
        client_id: Some("shared-id".to_owned()),
        remote_ip: Some(remote_ip.clone()),
        ..FindParams::default()
    });
    assert_eq!(name(found).as_deref(), Some("broad"));
    assert_eq!(
        name(storage.find(&by_ip(&remote_ip))).as_deref(),
        Some("narrow")
    );

    Ok(())
}

#[derive(Clone)]
struct StaticDhcp {
    ip: Addr,
    mac: Vec<u8>,
}

impl ClientDhcp for StaticDhcp {
    fn leases(&self) -> Vec<(Addr, String)> {
        Vec::new()
    }

    fn host_by_ip(&self, _ip: &Addr) -> Option<String> {
        None
    }

    fn mac_by_ip(&self, ip: &Addr) -> Option<Vec<u8>> {
        (ip == &self.ip).then(|| self.mac.clone())
    }
}

#[test]
fn find_uses_dhcp_mac_and_loose_zone_fallback() -> Result<(), Error> {
    let leased_ip = Addr::parse("192.0.2.77")?;
    let storage = with_dhcp(&leased_ip, vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x10])?;
    let mut by_mac = PersistentClient::new("mac-laptop", "uid-mac");
    by_mac.set_ids(["aa:bb:cc:dd:ee:10"])?;
    storage.add(by_mac)?;

    let found = storage.find(&by_ip(&leased_ip));
    assert_eq!(name(found).as_deref(), Some("mac-laptop"));
    assert_eq!(
        name(storage.find_loose(&leased_ip, "not-a-client-id")).as_deref(),
        Some("mac-laptop")
    );

    let mut zoned = PersistentClient::new("zoned", "uid-zoned");
    zoned.set_ids(["fe80::1%eth0"])?;
    storage.add(zoned)?;
    let no_zone = Addr::parse("fe80::1")?;
    assert_eq!(
        name(storage.find_loose(&no_zone, "")).as_deref(),
        Some("zoned")
    );

    Ok(())
}

#[test]
fn subnet_conflicts_are_exact_and_cidr_lookup_is_exact() -> Result<(), Error> {
    let storage = new_storage()?;
    let mut first = PersistentClient::new("first", "uid-first");
    first.set_ids(["198.51.100.0/24"])?;
    storage.add(first)?;

    let mut overlapping = PersistentClient::new("overlapping", "uid-overlapping");
    overlapping.set_ids(["198.51.100.0/25"])?;
    storage.add(overlapping)?;

    let mut duplicate = PersistentClient::new("duplicate", "uid-duplicate");
    duplicate.set_ids(["198.51.100.0/24"])?;
    assert!(storage.add(duplicate).is_err());

    let exact = Prefix::parse("198.51.100.0/24")?;
    let found = storage.find(&FindParams {
        subnet: Some(exact),
        ..FindParams::default()
    });
    assert_eq!(name(found).as_deref(), Some("first"));

    Ok(())
}

#[test]
fn index_clashes_cover_ip_subnet_mac_and_client_id() -> Result<(), Error> {
    for (name, id) in [
        ("ip", "1.1.1.1"),
        ("subnet", "2.2.2.0/24"),
        ("mac", "11:11:11:11:11:11"),
        ("client_id", "client-id"),
    ] {
        let storage = new_storage()?;
        let mut existing = PersistentClient::new(format!("existing-{name}"), "uid-existing");
        existing.set_ids([id])?;
        storage.add(existing)?;

        let mut duplicate = PersistentClient::new(format!("duplicate-{name}"), "uid-duplicate");
        duplicate.set_ids([id])?;
        assert!(storage.add(duplicate.clone()).is_err(), "{name} collision");

        assert!(storage.remove_by_name(&format!("existing-{name}")));
        assert!(storage.add(duplicate).is_ok(), "{name} after removal");
    }

    Ok(())
}

#[test]
fn subnet_lookup_strips_zone_for_link_local_addresses() -> Result<(), Error> {
    let storage = new_storage()?;
    let mut link_local = PersistentClient::new("link-local", "uid-link-local");
    link_local.set_ids(["fe80::/16"])?;
    storage.add(link_local)?;

    let remote = Addr::parse("fe80::abcd:abcd:abcd:ab%eth0")?;
    assert_eq!(
        name(storage.find(&by_ip(&remote))).as_deref(),
        Some("link-local")
    );

    Ok(())
}

#[test]
fn range_by_name_is_sorted_like_go_storage() -> Result<(), Error> {
    let storage = new_storage()?;
    for (name, id) in [
        ("zulu", "zulu-id"),
        ("alpha", "alpha-id"),
        ("mike", "mike-id"),
    ] {
        let mut client = PersistentClient::new(name, format!("uid-{name}"));
        client.set_ids([id])?;
        storage.add(client)?;
    }

    let mut names = Vec::new();
    storage.range_by_name(|c| {
        names.push(c.name().to_owned());
        true
    });
    assert_eq!(names, ["alpha", "mike", "zulu"]);

    Ok(())
}

/// Found by `tests/fuzz.rs`.
#[test]
fn a_lease_ends_find_loose_without_a_client() -> Result<(), Error> {
    let ip = Addr::parse("192.0.2.2")?;
    let storage = with_dhcp(&ip, vec![2, 0, 0x5e, 0x10, 0, 0])?;
    let mut client = PersistentClient::new("by-ip", "uid");
    client.set_ids(["192.0.2.2"])?;
    storage.add(client)?;

    assert_eq!(name(storage.find_loose(&ip, "")), None);

    Ok(())
}

/// Go panics on this text, which its MAC check accepts and its parser rejects.
#[test]
fn text_that_panics_go_is_a_client_id() -> Result<(), Error> {
    let id = "a".repeat(59);
    assert_eq!(FindParams::parse(&id)?.client_id, Some(id));

    Ok(())
}
