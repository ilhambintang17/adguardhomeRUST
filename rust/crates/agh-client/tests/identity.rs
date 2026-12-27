use agh_client::PersistentClient;

#[test]
fn set_ids_groups_sorts_and_normalizes_like_go() -> Result<(), agh_base::Error> {
    let mut client = PersistentClient::new("kid-tablet", "client-uid");
    client.set_ids([
        "kid-id",
        "aa:bb:cc:dd:ee:10",
        "192.0.2.10",
        "198.51.100.0/24",
        "KID-DEVICE",
    ])?;

    assert_eq!(
        client.identifiers(),
        [
            "192.0.2.10",
            "198.51.100.0/24",
            "aa:bb:cc:dd:ee:10",
            "kid-device",
            "kid-id",
        ]
    );

    Ok(())
}

#[test]
fn persistent_equal_ids_matches_all_go_identifier_cases() -> Result<(), agh_base::Error> {
    let cases: &[(&str, &[&str], &[&str], bool)] = &[
        ("single_ip", &["1.1.1.1"], &["1.1.1.1"], true),
        ("single_ip_not_equal", &["1.1.1.1"], &["2.2.2.2"], false),
        (
            "ips_not_equal",
            &["1.1.1.1", "2.2.2.2"],
            &["1.1.1.1", "0.0.0.0"],
            false,
        ),
        (
            "ips_mixed_equal",
            &["1.1.1.1", "2.2.2.2"],
            &["2.2.2.2", "1.1.1.1"],
            true,
        ),
        ("single_subnet", &["1.1.1.1/11"], &["1.1.1.1/11"], true),
        (
            "subnets_not_equal",
            &["1.1.1.1", "2.2.2.2", "1.1.1.1/11", "2.2.2.2/22"],
            &["1.1.1.1", "2.2.2.2", "1.1.1.1/11", "0.0.0.0/0"],
            false,
        ),
        (
            "subnets_mixed_equal",
            &["1.1.1.1", "2.2.2.2", "1.1.1.1/11", "2.2.2.2/22"],
            &["2.2.2.2/22", "1.1.1.1/11", "2.2.2.2", "1.1.1.1"],
            true,
        ),
        (
            "single_mac",
            &["11-11-11-11-11-11"],
            &["11-11-11-11-11-11"],
            true,
        ),
        (
            "single_mac_not_equal",
            &["11-11-11-11-11-11"],
            &["22-22-22-22-22-22"],
            false,
        ),
        (
            "macs_not_equal",
            &[
                "1.1.1.1",
                "2.2.2.2",
                "1.1.1.1/11",
                "2.2.2.2/22",
                "11-11-11-11-11-11",
                "22-22-22-22-22-22",
            ],
            &[
                "1.1.1.1",
                "2.2.2.2",
                "1.1.1.1/11",
                "2.2.2.2/22",
                "11-11-11-11-11-11",
                "00-00-00-00-00-00",
            ],
            false,
        ),
        (
            "macs_mixed_equal",
            &[
                "1.1.1.1",
                "2.2.2.2",
                "1.1.1.1/11",
                "2.2.2.2/22",
                "11-11-11-11-11-11",
                "22-22-22-22-22-22",
            ],
            &[
                "22-22-22-22-22-22",
                "11-11-11-11-11-11",
                "2.2.2.2/22",
                "1.1.1.1/11",
                "2.2.2.2",
                "1.1.1.1",
            ],
            true,
        ),
        ("single_client_id", &["client1"], &["client1"], true),
        (
            "single_client_id_not_equal",
            &["client1"],
            &["client2"],
            false,
        ),
        (
            "client_ids_not_equal",
            &[
                "1.1.1.1",
                "2.2.2.2",
                "1.1.1.1/11",
                "2.2.2.2/22",
                "11-11-11-11-11-11",
                "22-22-22-22-22-22",
                "client1",
                "client2",
            ],
            &[
                "1.1.1.1",
                "2.2.2.2",
                "1.1.1.1/11",
                "2.2.2.2/22",
                "11-11-11-11-11-11",
                "22-22-22-22-22-22",
                "client1",
                "client0",
            ],
            false,
        ),
        (
            "client_ids_mixed_equal",
            &[
                "1.1.1.1",
                "2.2.2.2",
                "1.1.1.1/11",
                "2.2.2.2/22",
                "11-11-11-11-11-11",
                "22-22-22-22-22-22",
                "client1",
                "client2",
            ],
            &[
                "client2",
                "client1",
                "22-22-22-22-22-22",
                "11-11-11-11-11-11",
                "2.2.2.2/22",
                "1.1.1.1/11",
                "2.2.2.2",
                "1.1.1.1",
            ],
            true,
        ),
    ];

    for (name, ids, previous_ids, want) in cases {
        let mut current = PersistentClient::new("current", "uid-current");
        current.set_ids(ids.iter().copied())?;
        let mut previous = PersistentClient::new("previous", "uid-previous");
        previous.set_ids(previous_ids.iter().copied())?;

        assert_eq!(current.equal_ids(&previous), *want, "case: {name}");
    }

    Ok(())
}

#[test]
fn set_ids_accepts_go_mac_spellings_and_keeps_prior_values_on_error() -> Result<(), agh_base::Error>
{
    let mut client = PersistentClient::new("mac-client", "uid-mac");
    client.set_ids([
        "00:11:22:33:44:55",
        "00-11-22-33-44-56",
        "0011.2233.4457",
        "00-11-22-33-44-55-66-77",
    ])?;

    assert_eq!(
        client.identifiers(),
        [
            "00:11:22:33:44:55",
            "00:11:22:33:44:55:66:77",
            "00:11:22:33:44:56",
            "00:11:22:33:44:57",
        ]
    );

    assert!(
        client
            .set_ids(["retained-id", "invalid client id"])
            .is_err()
    );
    assert_eq!(
        client.identifiers().last().map(String::as_str),
        Some("retained-id")
    );

    Ok(())
}

#[test]
fn subnet_order_prefers_longer_prefix_before_address_order() -> Result<(), agh_base::Error> {
    let mut client = PersistentClient::new("subnets", "uid-subnets");
    client.set_ids([
        "192.0.2.0/24",
        "2001:db8::/32",
        "192.0.2.128/25",
        "192.0.2.64/26",
    ])?;

    assert_eq!(
        client.identifiers(),
        [
            "2001:db8::/32",
            "192.0.2.64/26",
            "192.0.2.128/25",
            "192.0.2.0/24",
        ]
    );

    Ok(())
}

#[test]
fn valid_ipv6_is_classified_before_eight_group_colon_mac() -> Result<(), agh_base::Error> {
    let mut client = PersistentClient::new("ipv6", "uid-ipv6");
    client.set_ids(["00:11:22:33:44:55:66:77"])?;

    assert_eq!(client.identifiers(), ["0:11:22:33:44:55:66:77"]);

    Ok(())
}

#[test]
fn go_mac_parser_supports_48_64_and_160_bit_spellings() -> Result<(), agh_base::Error> {
    let cases = [
        ("00005e005301", "00:00:5e:00:53:01"),
        ("0200.5e10.0000.0001", "02:00:5e:10:00:00:00:01"),
        (
            "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01",
            "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01",
        ),
        (
            "0000.0000.fe80.0000.0000.0000.0200.5e10.0000.0001",
            "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01",
        ),
        (
            "00000000fe8000000000000002005e1000000001",
            "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01",
        ),
    ];

    for (input, expected) in cases {
        let mut client = PersistentClient::new("mac-format", "uid-mac-format");
        client.set_ids([input])?;
        assert_eq!(client.identifiers(), [expected], "input: {input}");
    }

    Ok(())
}
