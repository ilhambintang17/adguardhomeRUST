use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use agh_dnsforward::{
    block_reply, filter_answer, BlockingMode, FilterResult, FilterRule, FilterSubject,
};
use agh_dnsmsg::{
    Msg, RData, Record, RCODE_NAME_ERROR, RCODE_REFUSED, TYPE_A, TYPE_AAAA, TYPE_CNAME,
};

fn query(name: &[u8], qtype: u16) -> Msg {
    let mut message = Msg::default();
    message.set_question(name.to_vec(), qtype);
    message.id = 42;
    message
}

fn result() -> FilterResult {
    FilterResult {
        reason: 3,
        rules: vec![FilterRule {
            text: "||blocked.example^".into(),
            filter_list_id: 17,
        }],
    }
}

#[test]
fn default_and_null_modes_return_zero_address_for_address_questions() {
    for mode in [BlockingMode::Default, BlockingMode::NullIp] {
        let a = block_reply(&query(b"blocked.example.", TYPE_A), &mode);
        assert_eq!(a.answer.len(), 1);
        assert_eq!(a.answer[0].data, RData::A(Some(Ipv4Addr::UNSPECIFIED)));

        let aaaa = block_reply(&query(b"blocked.example.", TYPE_AAAA), &mode);
        assert_eq!(aaaa.answer.len(), 1);
        assert_eq!(
            aaaa.answer[0].data,
            RData::Aaaa(Some(Ipv6Addr::UNSPECIFIED))
        );
    }
}

#[test]
fn nxdomain_and_refused_modes_set_the_go_response_codes() {
    let nxdomain = block_reply(&query(b"blocked.example.", TYPE_A), &BlockingMode::NxDomain);
    assert_eq!(nxdomain.rcode, RCODE_NAME_ERROR);
    assert!(nxdomain.answer.is_empty());

    let refused = block_reply(&query(b"blocked.example.", TYPE_A), &BlockingMode::Refused);
    assert_eq!(refused.rcode, RCODE_REFUSED);
    assert!(refused.answer.is_empty());
}

#[test]
fn custom_ip_mode_uses_family_specific_addresses() {
    let mode = BlockingMode::CustomIp {
        ipv4: Some(Ipv4Addr::new(198, 51, 100, 123)),
        ipv6: Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x123)),
    };
    assert_eq!(
        block_reply(&query(b"blocked.example.", TYPE_A), &mode).answer[0].data,
        RData::A(Some(Ipv4Addr::new(198, 51, 100, 123)))
    );
    assert_eq!(
        block_reply(&query(b"blocked.example.", TYPE_AAAA), &mode).answer[0].data,
        RData::Aaaa(Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x123)))
    );
}

#[test]
fn response_filter_matches_cname_target_and_keeps_original_answer() {
    let request = query(b"alias.example.", TYPE_A);
    let mut upstream = Msg::default();
    upstream.set_reply(&request);
    upstream.answer.push(Record::new(
        b"alias.example.".to_vec(),
        TYPE_CNAME,
        60,
        RData::Cname(b"blocked.example.".to_vec()),
    ));

    let Some(filtered) = filter_answer(&request, &upstream, &BlockingMode::Default, |subject| {
        matches!(subject, FilterSubject::Host(host) if host == b"blocked.example.").then(result)
    }) else {
        panic!("CNAME target should be checked");
    };

    assert_eq!(filtered.original, upstream);
    assert_eq!(filtered.result, result());
    assert_eq!(filtered.response.answer[0].name, b"alias.example.");
    assert_eq!(
        filtered.response.answer[0].data,
        RData::A(Some(Ipv4Addr::UNSPECIFIED))
    );
}

#[test]
fn response_filter_checks_upstream_a_and_aaaa_addresses() {
    for (qtype, data, want) in [
        (
            TYPE_A,
            RData::A(Some(Ipv4Addr::new(1, 2, 3, 4))),
            FilterSubject::Address(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
        ),
        (
            TYPE_AAAA,
            RData::Aaaa(Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77))),
            FilterSubject::Address(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77,
            ))),
        ),
    ] {
        let request = query(b"answer.example.", qtype);
        let mut upstream = Msg::default();
        upstream.set_reply(&request);
        upstream
            .answer
            .push(Record::new(b"answer.example.".to_vec(), qtype, 60, data));
        let Some(filtered) =
            filter_answer(&request, &upstream, &BlockingMode::Default, |subject| {
                (subject == want).then(result)
            })
        else {
            panic!("answer address should be checked");
        };
        assert_eq!(filtered.result, result());
        assert_eq!(filtered.original, upstream);
    }
}

#[test]
fn unmatched_response_is_left_unchanged() {
    let request = query(b"safe.example.", TYPE_A);
    let mut upstream = Msg::default();
    upstream.set_reply(&request);
    upstream.answer.push(Record::new(
        b"safe.example.".to_vec(),
        TYPE_A,
        60,
        RData::A(Some(Ipv4Addr::new(192, 0, 2, 1))),
    ));
    assert!(filter_answer(&request, &upstream, &BlockingMode::Default, |_| None).is_none());
}
