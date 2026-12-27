use agh_base::{
    Error,
    netip::{Addr, Prefix},
};
use agh_client::{DhcpMacByIp, FindParams, PersistentClient, Storage};

#[test]
fn add_conflict_update_and_remove_match_go_storage() -> Result<(), Error> {
    let mut storage = Storage::default();
    let mut original = PersistentClient::new("kid-tablet", "uid-kid");
    original.set_ids(["kid-id", "192.0.2.10"])?;
    storage.add(original)?;

    let mut duplicate = PersistentClient::new("other", "uid-other");
    duplicate.set_ids(["192.0.2.10"])?;
    assert!(storage.add(duplicate).is_err());

    let mut update = PersistentClient::new("kid-updated", "");
    update.set_ids(["kid-new-id", "192.0.2.11"])?;
    storage.update("kid-tablet", update)?;

    assert!(
        storage
            .find(FindParams {
                remote_ip: Some(&Addr::parse("192.0.2.10")?),
                ..FindParams::default()
            })
            .is_none()
    );
    let found = storage.find(FindParams {
        client_id: Some("kid-new-id"),
        ..FindParams::default()
    });
    assert_eq!(found.map(PersistentClient::name), Some("kid-updated"));
    assert_eq!(found.map(PersistentClient::uid), Some("uid-kid"));

    assert!(storage.remove_by_name("kid-updated"));
    assert!(!storage.remove_by_name("kid-updated"));
    assert_eq!(storage.size(), 0);

    Ok(())
}

#[test]
fn find_ip_uses_longest_subnet_and_find_params_priority() -> Result<(), Error> {
    let mut storage = Storage::default();
    let mut broad = PersistentClient::new("broad", "uid-broad");
    broad.set_ids(["192.0.2.0/24", "shared-id"])?;
    storage.add(broad)?;
    let mut narrow = PersistentClient::new("narrow", "uid-narrow");
    narrow.set_ids(["192.0.2.128/25", "narrow-id"])?;
    storage.add(narrow)?;

    let remote_ip = Addr::parse("192.0.2.200")?;
    let found = storage.find(FindParams {
        client_id: Some("shared-id"),
        remote_ip: Some(&remote_ip),
        ..FindParams::default()
    });
    assert_eq!(found.map(PersistentClient::name), Some("broad"));
    assert_eq!(
        storage.find_by_ip(&remote_ip).map(PersistentClient::name),
        Some("narrow")
    );

    Ok(())
}

#[derive(Clone)]
struct StaticDhcp {
    ip: Addr,
    mac: Vec<u8>,
}

impl DhcpMacByIp for StaticDhcp {
    fn mac_by_ip(&self, ip: &Addr) -> Option<Vec<u8>> {
        (ip == &self.ip).then(|| self.mac.clone())
    }
}

#[test]
fn find_uses_dhcp_mac_and_loose_zone_fallback() -> Result<(), Error> {
    let mut storage = Storage::default();
    let mut by_mac = PersistentClient::new("mac-laptop", "uid-mac");
    by_mac.set_ids(["aa:bb:cc:dd:ee:10"])?;
    storage.add(by_mac)?;

    let leased_ip = Addr::parse("192.0.2.77")?;
    let dhcp = StaticDhcp {
        ip: leased_ip.clone(),
        mac: vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x10],
    };
    let found = storage.find_with_dhcp(
        FindParams {
            remote_ip: Some(&leased_ip),
            ..FindParams::default()
        },
        &dhcp,
    );
    assert_eq!(found.map(PersistentClient::name), Some("mac-laptop"));
    assert_eq!(
        storage
            .find_loose_with_dhcp(&leased_ip, "not-a-client-id", &dhcp)
            .map(PersistentClient::name),
        Some("mac-laptop")
    );

    let mut zoned = PersistentClient::new("zoned", "uid-zoned");
    zoned.set_ids(["fe80::1%eth0"])?;
    storage.add(zoned)?;
    let no_zone = Addr::parse("fe80::1")?;
    assert_eq!(
        storage
            .find_loose_with_dhcp(
                &no_zone,
                "",
                &StaticDhcp {
                    ip: Addr::parse("192.0.2.200")?,
                    mac: vec![],
                }
            )
            .map(PersistentClient::name),
        Some("zoned")
    );

    Ok(())
}

#[test]
fn subnet_conflicts_are_exact_and_cidr_lookup_is_exact() -> Result<(), Error> {
    let mut storage = Storage::default();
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
    assert_eq!(
        storage.find_by_subnet(exact).map(PersistentClient::name),
        Some("first")
    );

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
        let mut storage = Storage::default();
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
    let mut storage = Storage::default();
    let mut link_local = PersistentClient::new("link-local", "uid-link-local");
    link_local.set_ids(["fe80::/16"])?;
    storage.add(link_local)?;

    let remote = Addr::parse("fe80::abcd:abcd:abcd:ab%eth0")?;
    assert_eq!(
        storage.find_by_ip(&remote).map(PersistentClient::name),
        Some("link-local")
    );

    Ok(())
}

#[test]
fn range_by_name_is_sorted_like_go_storage() -> Result<(), Error> {
    let mut storage = Storage::default();
    for (name, id) in [
        ("zulu", "zulu-id"),
        ("alpha", "alpha-id"),
        ("mike", "mike-id"),
    ] {
        let mut client = PersistentClient::new(name, format!("uid-{name}"));
        client.set_ids([id])?;
        storage.add(client)?;
    }

    let names: Vec<_> = storage
        .range_by_name()
        .map(PersistentClient::name)
        .collect();
    assert_eq!(names, ["alpha", "mike", "zulu"]);

    Ok(())
}
