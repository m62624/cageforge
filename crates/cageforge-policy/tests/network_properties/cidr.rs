// SPDX-License-Identifier: Apache-2.0

use cageforge_policy::{
    ConnectionAuthorization,
    DomainAccess::{Allow, Deny},
    DomainMode, DomainRule, LocalNetworkAccess, NetworkDecision, NetworkPolicy, PolicyError,
    ResolvedNetworkTarget,
};
use std::net::{Ipv4Addr, Ipv6Addr};

fn restricted() -> NetworkPolicy {
    NetworkPolicy::enabled().with_domain_mode(DomainMode::Restricted)
}

fn permits(policy: &NetworkPolicy, endpoint: &str) -> bool {
    policy
        .decision_for_domain_with_resolved_ips(endpoint, &[])
        .unwrap()
        == NetworkDecision::Allow
}

#[test]
fn canonical_selector_and_concrete_host_grammars_are_distinct() {
    let pattern = DomainRule::new("[a-z]:443", Deny).unwrap();
    assert_eq!(pattern.host(), "[a-z]");
    assert!(pattern.matches("b"));
    let rule = DomainRule::new("[FD12:3456:0000:0::/48]:0080-0080", Allow).unwrap();
    assert_eq!(rule.pattern(), "[fd12:3456::/48]:80");
    assert_eq!(rule.host(), "fd12:3456::/48");
    assert_eq!(rule, DomainRule::new(rule.pattern(), Allow).unwrap());
    assert_eq!(rule.ip_prefix(), Some(("fd12:3456::".parse().unwrap(), 48)));
    assert_ne!(
        DomainRule::new("8.8.8.8", Deny).unwrap(),
        DomainRule::new("8.8.8.8/32", Deny).unwrap()
    );
    for bad in ["192.168.0.104/24", "fe80::1/64", "1.2.3.4/0:80"] {
        assert_eq!(DomainRule::new(bad, Allow), Err(PolicyError::CidrHostBits));
    }
    for bad in [
        "192.168.0.0/33",
        "::/129",
        "::/",
        ":://64",
        "[::/0]",
        "::/0:443",
        "fe80::%1/64",
        "[fe80::%25en0/64]:42",
        "[192.168.0.0/24]:80",
        "[fd12::]/16:1",
        "http://1.2.3.4/32",
        "*.example.org/8",
        "192.168.0.*/24",
        "1.2.3.4/+32",
        "0.0.0.0/0:",
        "[::/0]:1-0",
        "[::/0]:65536",
        "[::/0]:0x12",
        "[::/0]:-1",
    ] {
        assert!(DomainRule::new(bad, Allow).is_err(), "{bad}");
    }
    for pattern in ["192.168.0.0/24", "[fd12:3456::/48]:443"] {
        assert!(restricted().decision_for_domain(pattern).is_err());
        assert!(ResolvedNetworkTarget::new(pattern, []).is_err());
    }
}

#[test]
fn local_exceptions_require_a_single_address_or_a_wholly_private_prefix() {
    for (network, ip, expected) in [
        ("10.0.0.0/8", "10.255.255.255", true),
        ("10.0.0.0/7", "10.0.0.0", false),
        ("172.16.0.0/12", "172.31.255.255", true),
        ("172.0.0.0/11", "172.16.0.1", false),
        ("192.168.0.0/16", "192.168.0.0", true),
        ("192.168.0.0/15", "192.168.0.255", false),
        ("192.168.0.*", "192.168.0.1", false),
        ("0.0.0.0/0", "192.168.0.1", false),
        ("0.0.0.0/0", "8.8.8.8", true),
        ("127.0.0.0/31", "127.0.0.1", false),
        ("127.0.0.1/32", "127.0.0.1", true),
        ("fc00::/7", "fdff:ffff::1", true),
        ("fc00::/6", "fdff:ffff::1", false),
        ("::/0", "::1", false),
        ("::1/128", "::1", true),
        ("fe80::/64", "fe80::1", false),
        ("::/0", "64:ff9b::a00:1", false),
        ("::/0", "64:ff9b::808:808", true),
        ("::/0", "::ffff:10.0.0.1", false),
    ] {
        let policy = restricted().with_domain(network, Allow).unwrap();
        assert_eq!(permits(&policy, ip), expected, "{network} {ip}");
        assert!(permits(
            &policy.with_local_network_access(LocalNetworkAccess::Allow),
            ip
        ));
    }
}

#[test]
fn veto_an_entire_snapshot_without_granting_dns_from_a_subnet() {
    let p = restricted()
        .with_domain("8.0.0.0/8", Allow)
        .unwrap()
        .with_domain("192.168.0.0/24", Allow)
        .unwrap()
        .with_domain("8.8.8.8/32:443", Deny)
        .unwrap();
    let lookup = |policy: &NetworkPolicy, host: &str, addr: &[&str]| {
        let addresses: Vec<_> = addr.iter().map(|s| s.parse().unwrap()).collect();
        policy
            .decision_for_domain_with_resolved_ips(host, &addresses)
            .unwrap()
            == NetworkDecision::Allow
    };
    assert!(!lookup(&p, "a.example", &["8.8.4.4"]));
    let p = p.with_domain("a.example", Allow).unwrap();
    assert!(lookup(&p, "a.example:443", &["1.1.1.1"]));
    assert!(!lookup(&p, "a.example:443", &["192.168.0.104"]));
    for ips in [
        ["8.8.8.8", "1.1.1.1"],
        ["1.1.1.1", "8.8.8.8"],
        ["1.1.1.1", "::ffff:8.8.8.8"],
    ] {
        assert!(!lookup(&p, "a.example:443", &ips));
        assert!(lookup(&p, "a.example:80", &ips));
    }
    let exact = restricted()
        .with_domain("a.example", Allow)
        .unwrap()
        .with_domain("8.8.8.8", Deny)
        .unwrap();
    assert!(lookup(&exact, "a.example:443", &["8.8.8.8"]));
    assert!(!permits(&p, "[::ffff:8.8.4.4]:80"));
    let p = p.with_domain("::/0", Allow).unwrap();
    assert!(!permits(&p, "[::ffff:8.8.8.8]:443"));
    assert!(permits(&p, "[::ffff:8.8.8.8]:80"));
    let candidate = "[::ffff:8.8.8.8]:80".parse().unwrap();
    let target = ResolvedNetworkTarget::new("a.example:80", [candidate]).unwrap();
    let ConnectionAuthorization::Allowed(addr) =
        p.authorize_connection(&target, candidate).unwrap()
    else {
        panic!()
    };
    assert_eq!(addr.into_socket_addr(), candidate);
    assert_eq!(
        p.authorize_connection(&target, "8.8.8.8:80".parse().unwrap())
            .unwrap(),
        ConnectionAuthorization::Denied
    );
}

#[test]
fn port_qualifiers_do_not_disappear_when_intervals_merge() {
    let mut rules = Vec::new();
    for n in 0u16..128 {
        let first = n * 512;
        rules.push(DomainRule::new(format!("8.8.0.0/16:{first}-{}", first + 511), Allow).unwrap());
    }
    let mut net = restricted().with_domain_rules(rules).unwrap();
    assert!(!permits(&net, "8.8.8.8"));
    for port in [0, 1, 511, 512, 65534, 65535] {
        assert!(permits(&net, &format!("8.8.8.8:{port}")));
    }
    net = net
        .with_domain("8.8.8.8/32:65535", Deny)
        .unwrap()
        .with_domain("8.8.8.?:443", Deny)
        .unwrap();
    assert!(!permits(&net, "8.8.8.8:443"));
    assert!(!permits(&net, "8.8.8.8:65535"));
    assert!(permits(&net, "8.8.8.8:65534"));
    let mut matched = 0;
    net.visit_ip_rules("8.8.8.8".parse().unwrap(), 32, |_| matched += 1);
    assert_eq!(matched, 130);
}

// Enumerate a small address and port space. The oracle works directly
// with inclusive endpoints, independently of both prefix lookup strategies.
#[test]
fn every_cell_agrees_with_interval_oracle_and_is_order_independent() {
    let mut seed = 0x5eed_u32;
    let mut next = || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        seed >> 16
    };
    for count in [0, 1, 8, 16, 17, 32, 128, 1024] {
        let mut ranges = Vec::new();
        let mut rules = Vec::new();
        for _ in 0..count {
            let width = next() % 6;
            let low = ((next() % 32) >> width) << width;
            let high = low + (1 << width) - 1;
            let first = next() % 8;
            let last = first + next() % (8 - first);
            let deny = next() % 4 == 1;
            ranges.push((low, high, first, last, deny));
            for pattern in [
                format!("8.8.8.{low}/{}:{first}-{last}", 32 - width),
                format!("[2606:4700::{low:x}/{}]:{first}-{last}", 128 - width),
            ] {
                rules.push(DomainRule::new(pattern, if deny { Deny } else { Allow }).unwrap());
            }
        }
        let direct = restricted().with_domain_rules(rules.clone()).unwrap();
        rules.reverse();
        let reverse = restricted()
            .with_domain_rules(rules)
            .unwrap()
            .normalized()
            .unwrap();
        for value in 0..32 {
            for port in 0..8 {
                let mut expected = false;
                for &(l, h, a, b, deny) in &ranges {
                    if (l..=h).contains(&value) && (a..=b).contains(&port) {
                        expected = !deny;
                        if deny {
                            break;
                        }
                    }
                }
                for endpoint in [
                    format!("8.8.8.{value}:{port}"),
                    format!("[2606:4700::{value:x}]:{port}"),
                ] {
                    for policy in [&direct, &reverse] {
                        assert_eq!(
                            permits(policy, &endpoint),
                            expected,
                            "{endpoint} count {count}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn boundaries_and_nested_exceptions_follow_every_covering_rule() {
    for bits in [0u32, 1, 7, 8, 12, 20, 24, 25, 31, 32, 48, 64, 127, 128] {
        for width in [32, 128] {
            if bits > width {
                continue;
            }
            let host = |v: u128| {
                if width == 32 {
                    Ipv4Addr::from(v as u32).to_string()
                } else {
                    Ipv6Addr::from(v).to_string()
                }
            };
            let top = if width == 32 {
                u32::MAX as u128
            } else {
                u128::MAX
            };
            let last = top.checked_shr(bits).unwrap_or(0);
            let net = restricted()
                .with_local_network_access(LocalNetworkAccess::Allow)
                .with_domain(format!("{}/{bits}", host(0)), Allow)
                .unwrap();
            assert!(permits(&net, &host(0)));
            assert!(permits(&net, &host(last)));
            if last < top {
                assert!(!permits(&net, &host(last + 1)));
            }
            if bits < width {
                let split = restricted()
                    .with_local_network_access(LocalNetworkAccess::Allow)
                    .with_domain(format!("{}/{}", host(0), bits + 1), Allow)
                    .unwrap()
                    .with_domain(format!("{}/{}", host(last / 2 + 1), bits + 1), Allow)
                    .unwrap();
                for v in [0, last / 2, last / 2 + 1, last, top] {
                    assert_eq!(permits(&net, &host(v)), permits(&split, &host(v)));
                }
            }
            let denied = net.with_domain(format!("{}/0", host(0)), Deny).unwrap();
            assert!(!permits(&denied, &host(0)));
        }
    }
}
