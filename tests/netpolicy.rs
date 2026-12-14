//! Network-policy classification tests: URL grammar strictness against SSRF
//! confusion primitives and special-use address rejection including the
//! IPv4-mapped IPv6 smuggling forms.

use signet::netpolicy::{PolicyRejection, address_permitted, parse_endpoint};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn parse(input: &str) -> Result<(bool, &str, u16), PolicyRejection> {
    parse_endpoint(input).map(|e| {
        let host: &'static str = Box::leak(e.host.into_boxed_str());
        (e.tls, host, e.port)
    })
}

#[test]
fn valid_endpoints_parse_with_defaults() {
    assert_eq!(
        parse("http://ocsp.example.com/").unwrap(),
        (false, "ocsp.example.com", 80)
    );
    assert_eq!(
        parse("https://ca.example.ro:8443/crl/ca.crl").unwrap(),
        (true, "ca.example.ro", 8443)
    );
    assert_eq!(
        parse("http://1.2.3.4/ocsp").unwrap(),
        (false, "1.2.3.4", 80)
    );
    assert_eq!(
        parse("http://[2606:4700:4700::1111]/").unwrap(),
        (false, "2606:4700:4700::1111", 80)
    );
    assert_eq!(parse("https://EXAMPLE.com/x").unwrap().1, "example.com");
}

#[test]
fn confusion_primitives_are_rejected() {
    assert_eq!(
        parse("http://evil.com@127.0.0.1/").unwrap_err(),
        PolicyRejection::UserinfoPresent
    );
    assert_eq!(
        parse("http://127.0.0.1@evil.com/").unwrap_err(),
        PolicyRejection::UserinfoPresent
    );
    assert_eq!(
        parse("ftp://example.com/x").unwrap_err(),
        PolicyRejection::UnsupportedScheme
    );
    assert_eq!(
        parse("gopher://x/").unwrap_err(),
        PolicyRejection::UnsupportedScheme
    );
    assert_eq!(
        parse(r"http://example.com\@evil/").unwrap_err(),
        PolicyRejection::MalformedUrl
    );
    assert_eq!(
        parse("http:///path").unwrap_err(),
        PolicyRejection::MalformedUrl
    );
    assert_eq!(
        parse("http://example.com:0/").unwrap_err(),
        PolicyRejection::InvalidPort
    );
    assert_eq!(
        parse("http://example.com:99999/").unwrap_err(),
        PolicyRejection::InvalidPort
    );
    assert_eq!(
        parse("http://ex ample.com/").unwrap_err(),
        PolicyRejection::MalformedUrl
    );
    assert_eq!(
        parse("http://evil.com/x#frag").unwrap_err(),
        PolicyRejection::MalformedUrl
    );
    assert_eq!(
        parse("http://evil.com/x?query").unwrap_err(),
        PolicyRejection::MalformedUrl
    );
    assert_eq!(
        parse("http://[127.0.0.1]/").unwrap_err(),
        PolicyRejection::InvalidHost
    );
    assert_eq!(
        parse("http://ho[st]/").unwrap_err(),
        PolicyRejection::MalformedUrl
    );
}

#[test]
fn numeric_host_smuggling_is_rejected() {
    // Decimal, hex and octal integer forms of 127.0.0.1 must never resolve.
    for form in [
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0X7F000001/",
        "http://0x7f.1/",
        "http://0177.0.0.1/",
        "http://127.1/",
    ] {
        assert!(parse(form).is_err(), "{form} must be rejected");
    }
    // Strict dotted-quad IPv4 literals still parse; classification rejects them.
    assert!(parse("http://127.0.0.1/").is_ok());
}

#[test]
fn ipv4_special_use_ranges_are_rejected() {
    let cases = [
        [0, 0, 0, 0],
        [0, 1, 2, 3], // this-network
        [10, 0, 0, 1],
        [10, 255, 255, 255], // private
        [100, 64, 0, 1],
        [100, 127, 255, 1], // shared CGNAT
        [127, 0, 0, 1],
        [127, 9, 9, 9], // loopback
        [169, 254, 0, 1],
        [169, 254, 169, 254], // link-local + metadata
        [172, 16, 0, 1],
        [172, 31, 255, 255], // private
        [192, 0, 0, 1],
        [192, 0, 2, 99],  // protocol + TEST-NET-1
        [192, 88, 99, 1], // 6to4 relay
        [192, 168, 0, 1],
        [192, 168, 255, 1], // private
        [198, 18, 0, 1],
        [198, 19, 255, 1], // benchmarking
        [198, 51, 100, 1], // TEST-NET-2
        [203, 0, 113, 5],  // TEST-NET-3
        [224, 0, 0, 1],
        [239, 255, 255, 255], // multicast
        [240, 0, 0, 1],
        [255, 255, 255, 255], // reserved/broadcast
    ];
    for octets in cases {
        let ip = Ipv4Addr::from(octets);
        assert!(!address_permitted(IpAddr::V4(ip)), "{ip} must be rejected");
    }
    // 100.128/ CGNAT boundary end and public examples pass.
    for octets in [
        [8, 8, 8, 8],
        [1, 1, 1, 1],
        [100, 128, 0, 1],
        [100, 63, 255, 255],
        [172, 15, 255, 255],
        [192, 0, 1, 1],
        [192, 167, 255, 255],
        [172, 32, 0, 1],
        [203, 0, 114, 1],
    ] {
        let ip = Ipv4Addr::from(octets);
        assert!(address_permitted(IpAddr::V4(ip)), "{ip} must be permitted");
    }
}

#[test]
fn ipv6_special_use_ranges_are_rejected() {
    let rejected = [
        "::",
        "::1",
        "fe80::1",
        "fe80::dead:beef",
        "febf::ffff",
        "fc00::1",
        "fd00::1234",
        "ff02::1",
        "2001:db8::1",
        "2001:db8:ffff::1",
        "100::1",
        "2002:7f00:1::",
        "2001::1",
        "2001:2::1",
        "3fff::1",
        "64:ff9b:1::1",
    ];
    for text in rejected {
        let ip: Ipv6Addr = text.parse().unwrap();
        assert!(
            !address_permitted(IpAddr::V6(ip)),
            "{text} must be rejected"
        );
    }
    let public: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
    assert!(address_permitted(IpAddr::V6(public)));
}

#[test]
fn ipv4_in_ipv6_smuggling_is_normalized_and_rejected() {
    // The classic bypass: mapped/compatible/NAT64 forms of private addresses.
    let cases = [
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:192.168.1.1",
        "::ffff:169.254.169.254",
        "::ffff:100.64.0.1",
        "::127.0.0.1",
        "::10.0.0.1",
        "64:ff9b::7f00:1",
        "64:ff9b::a00:1",
        "64:ff9b::a9fe:a9fe",
    ];
    for text in cases {
        let ip: Ipv6Addr = text.parse().unwrap();
        assert!(
            !address_permitted(IpAddr::V6(ip)),
            "{text} must be rejected after normalization"
        );
    }
    // Mapped public addresses follow the embedded v4 verdict.
    let mapped_public: Ipv6Addr = "::ffff:8.8.8.8".parse().unwrap();
    assert!(address_permitted(IpAddr::V6(mapped_public)));
}
