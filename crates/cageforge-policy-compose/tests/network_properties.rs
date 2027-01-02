// SPDX-License-Identifier: Apache-2.0

use cageforge_command::EnvironmentSpec;
use cageforge_policy::{
    ConnectionAuthorization, DomainAccess, LocalNetworkAccess, NetworkDecision, NetworkPolicy,
    ResolvedNetworkTarget, SandboxPolicy,
};
use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};
use proptest::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn public_ip() -> impl Strategy<Value = IpAddr> {
    prop::sample::select(vec![
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    ])
}

fn non_public_ip() -> impl Strategy<Value = IpAddr> {
    prop::sample::select(vec![
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
    ])
}

fn network(local_access: LocalNetworkAccess) -> NetworkPolicy {
    NetworkPolicy::enabled()
        .with_local_network_access(local_access)
        .with_domain("service.example", DomainAccess::Allow)
        .expect("valid domain rule")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn composition_never_widens_resolved_network_targets(
        public in public_ip(),
        local in non_public_ip(),
        requested_allow_local in any::<bool>(),
        ceiling_allow_local in any::<bool>(),
    ) {
        let requested = SandboxPolicy::new(
            cageforge_policy::FilesystemPolicy::restricted([]),
            network(if requested_allow_local {
                LocalNetworkAccess::Allow
            } else {
                LocalNetworkAccess::Deny
            }),
        );
        let ceiling = PolicyCeiling::new(
            SandboxPolicy::new(
                cageforge_policy::FilesystemPolicy::restricted([]),
                network(if ceiling_allow_local {
                    LocalNetworkAccess::Allow
                } else {
                    LocalNetworkAccess::Deny
                }),
            ),
            EnvironmentSpec::empty(),
        );
        let effective = compose(CompositionRequest::new(
            &requested,
            &EnvironmentSpec::empty(),
            &ceiling,
        ))
        .expect("valid policies compose");

        prop_assert_eq!(
            effective
                .network()
                .decision_for_domain_with_resolved_ips("service.example", &[public])
                .expect("valid public target"),
            NetworkDecision::Allow,
        );
        prop_assert_eq!(
            effective
                .network()
                .decision_for_domain_with_resolved_ips("service.example", &[local])
                .expect("valid local target"),
            if requested_allow_local && ceiling_allow_local {
                NetworkDecision::Allow
            } else {
                NetworkDecision::Deny
            },
        );
        prop_assert_eq!(
            effective
                .network()
                .decision_for_domain_with_resolved_ips("service.example", &[])
                .expect("failed resolution"),
            NetworkDecision::Deny,
        );

        let checked = SocketAddr::new(Ipv4Addr::new(8, 8, 8, 8).into(), 443);
        let changed = SocketAddr::new(Ipv4Addr::new(1, 1, 1, 1).into(), 443);
        let target = ResolvedNetworkTarget::new("service.example", [checked])
            .expect("valid resolved target");
        let authorization = effective
            .network()
            .authorize_connection(&target, checked)
            .expect("checked address authorization");
        match authorization {
            ConnectionAuthorization::Allowed(address) => {
                prop_assert_eq!(address.into_socket_addr(), checked);
            }
            other => prop_assert!(false, "expected allowed authorization, got {other:?}"),
        }
        prop_assert_eq!(
            effective
                .network()
                .authorize_connection(&target, changed)
                .expect("changed address authorization"),
            ConnectionAuthorization::Denied,
        );
    }
}

#[test]
fn online_display_validation_agrees_with_linux_destination_checks() {
    use cageforge_policy::{DomainMode, LinuxGuiMode, PolicyError};
    let env = EnvironmentSpec::empty();
    let ceiling = PolicyCeiling::new(SandboxPolicy::full_access(), env.clone());
    let compose_request =
        |request: &SandboxPolicy| compose(CompositionRequest::new(request, &env, &ceiling));
    for local in [LocalNetworkAccess::Deny, LocalNetworkAccess::Allow] {
        for domains in [
            DomainMode::Disabled,
            DomainMode::Restricted,
            DomainMode::Enabled,
        ] {
            let base = NetworkPolicy::enabled()
                .with_domain_mode(domains)
                .with_local_network_access(local);
            for network in [
                base.clone(),
                base.with_domain("example.org", DomainAccess::Deny).unwrap(),
            ] {
                let policy =
                    SandboxPolicy::new(cageforge_policy::FilesystemPolicy::restricted([]), network);
                let plain = compose_request(&policy).unwrap();
                let requirements = plain.network().requirements();
                let graphical = policy.with_linux_gui(LinuxGuiMode::Auto);
                // Linux routes all IP restrictions through the gateway. macOS
                // may also require a proxy for Unix socket isolation alone.
                if requirements.resolved_targets() {
                    let effective = compose_request(&graphical).unwrap();
                    assert_eq!(effective.linux_gui(), LinuxGuiMode::Auto);
                    assert_eq!(effective.network().requirements(), requirements);
                    assert!(requirements.requires_proxy() && requirements.local_ipc_isolation());
                } else {
                    assert_eq!(
                        graphical.validate(),
                        Err(PolicyError::LinuxGuiNetworkConflict)
                    );
                }
            }
        }
    }
}

#[test]
fn cidr_only_in_a_ceiling_checks_all_answers_and_selects_the_proxy() {
    let layer =
        |network| SandboxPolicy::new(cageforge_policy::FilesystemPolicy::restricted([]), network);
    let ceiling = PolicyCeiling::new(
        layer(
            NetworkPolicy::unrestricted()
                .with_domain("8.8.0.0/16:443", DomainAccess::Deny)
                .unwrap(),
        ),
        EnvironmentSpec::empty(),
    );
    let effective = compose(CompositionRequest::new(
        &layer(NetworkPolicy::unrestricted()),
        &EnvironmentSpec::empty(),
        &ceiling,
    ))
    .unwrap();
    let net = effective.network();
    let requirements = net.requirements();
    assert!(
        requirements.requires_proxy()
            && requirements.domain_rules()
            && requirements.resolved_targets()
    );
    for (answers, expected) in [
        (["1.1.1.1:443", "8.8.8.8:443"], false),
        (["8.8.8.8:443", "1.1.1.1:443"], false),
        (["1.1.1.1:443", "[::ffff:8.8.8.8]:443"], false),
        (["1.1.1.1:443", "1.1.1.2:80"], false),
        (["1.1.1.1:443", "[2606:4700::1]:443"], true),
    ] {
        let addrs = answers.map(|s| s.parse::<SocketAddr>().unwrap());
        let target = ResolvedNetworkTarget::new("api.example", addrs).unwrap();
        let candidates = net.authorize_candidates(&target, 443).unwrap();
        assert_eq!(candidates.len(), 2);
        for (outcome, addr) in candidates.zip(addrs) {
            match outcome {
                ConnectionAuthorization::Allowed(token) if expected => {
                    assert_eq!(token.into_socket_addr(), addr)
                }
                ConnectionAuthorization::Denied if !expected => {}
                _ => panic!("unexpected decision for {answers:?}"),
            }
        }
    }
}

#[test]
fn every_owner_must_independently_allow_private_literals() {
    let layer = |subnet: &str| {
        SandboxPolicy::new(
            cageforge_policy::FilesystemPolicy::restricted([]),
            NetworkPolicy::enabled()
                .with_domain_mode(cageforge_policy::DomainMode::Restricted)
                .with_domain(subnet, DomainAccess::Allow)
                .unwrap(),
        )
    };
    for (first, second, pass) in [
        ("10.0.0.0/8", "10.0.0.0/24", true),
        ("10.0.0.0/8", "0.0.0.0/0", false),
        ("0.0.0.0/0", "10.0.0.0/8", false),
        ("10.0.0.0/8", "10.0.1.0/24", false),
    ] {
        let ceiling = PolicyCeiling::new(layer(second), EnvironmentSpec::empty());
        let effective = compose(CompositionRequest::new(
            &layer(first),
            &EnvironmentSpec::empty(),
            &ceiling,
        ))
        .unwrap();
        let addr = "10.0.0.1:443".parse().unwrap();
        let target = ResolvedNetworkTarget::new("10.0.0.1:443", [addr]).unwrap();
        let decision = effective
            .network()
            .authorize_candidates(&target, 443)
            .unwrap()
            .next()
            .unwrap();
        assert_eq!(
            matches!(decision, ConnectionAuthorization::Allowed(_)),
            pass
        );
    }
}
