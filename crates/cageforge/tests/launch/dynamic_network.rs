// SPDX-License-Identifier: Apache-2.0

//! Portable checks for the whole approval set before starting a backend.
//! Check the direct IP decision, including local protections, without DNS.

use cageforge::{
    DomainAccess::{self, Allow, Deny},
    GrantAuthority, LaunchRequest, NetworkDecision, PermissionChange, PermissionMode,
    PermissionScope, PermissionSet, PolicyCeiling, RunError, Sandbox,
};

fn ceiling(allow: &[&str]) -> PolicyCeiling {
    allow
        .iter()
        .fold(PolicyCeiling::builder(), |builder, s| {
            builder.net(*s, Allow)
        })
        .build()
        .unwrap()
}

fn offline(owner: Option<&PolicyCeiling>) -> Sandbox {
    let mut builder = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .offline();
    if let Some(owner) = owner {
        builder = builder.ceiling(owner);
    }
    builder.build().unwrap()
}

fn request(
    sandbox: &Sandbox,
    target: &str,
    access: DomainAccess,
) -> Result<LaunchRequest, RunError> {
    sandbox
        .command("client")
        .request()
        .net(target, access)
        .build()
}

fn denied_by_owner(sandbox: &Sandbox, target: &str) {
    assert!(
        matches!(
            request(sandbox, target, Allow),
            Err(RunError::CeilingExceeded {
                field: "network.domains"
            })
        ),
        "{target}"
    );
}

#[test]
fn owner_layers_cover_the_whole_rectangle_before_approval() {
    let target = "192.168.0.0/24:443";
    let left = ceiling(&["192.168.0.0/25:443"]);
    let right = ceiling(&["192.168.0.128/25:443"]);
    for owner in [
        left.intersect(&right),
        PolicyCeiling::builder().offline().build().unwrap(),
        PolicyCeiling::builder()
            .net(target, Allow)
            .net("192.168.0.137/32:443", Deny)
            .build()
            .unwrap(),
        ceiling(&["192.168.0.0/25:443", "192.168.0.128/25:442"]),
    ] {
        denied_by_owner(&offline(Some(&owner)), target);
    }
    let joint = ceiling(&["192.168.0.0/25:443", "192.168.0.128/25:443"]);
    let sandbox = offline(Some(&joint));
    for target in [
        "192.168.0.0/16:443",
        "192.168.0.16/28:442-443",
        "192.168.0.16/28",
    ] {
        denied_by_owner(&sandbox, target);
    }
    for target in [target, "192.168.0.16/28:443", "192.168.0.255:443"] {
        let proposal = request(&sandbox, target, Allow).unwrap();
        assert_eq!(proposal.additional().network()[0].endpoint(), target);
        assert_eq!(proposal.additional().network().len(), 1);
        assert_eq!(
            proposal.proposed_permissions().unwrap().network(),
            proposal.additional().network()
        );
        assert_eq!(
            proposal.permissions().capabilities().network(),
            proposal.additional().network()
        );
        GrantAuthority::new()
            .approve(&proposal, PermissionScope::Launch)
            .unwrap();
    }
    let dir = tempfile::tempdir().unwrap();
    let files = PolicyCeiling::builder()
        .path(dir.path(), cageforge::Access::Read)
        .build()
        .unwrap();
    for owner in [None, Some(&files)] {
        let sandbox = offline(owner);
        assert!(request(&sandbox, target, Allow).is_ok());
    }
}

#[test]
fn intervals_union_without_a_65535_wraparound_or_implicit_wildcard() {
    for (first, last, target) in [
        ("server.test:0-65534", "server.test:65535", "server.test"),
        ("[fd12::/48]:0-65534", "[fd12::/48]:65535", "fd12::/48"),
        (
            "192.168.0.0/24:0-65534",
            "192.168.0.0/24:65535",
            "192.168.0.0/24",
        ),
    ] {
        let owner = ceiling(&[first, last]);
        let allowed = request(&offline(Some(&owner)), target, Allow).unwrap();
        assert_eq!(allowed.additional().network()[0].endpoint(), target);
        let first_only = ceiling(&[first]);
        denied_by_owner(&offline(Some(&first_only)), target);
        let last_only = ceiling(&[last]);
        let split = first_only.intersect(&last_only);
        denied_by_owner(&offline(Some(&split)), target);
    }
    let owner = ceiling(&["*.example.org:400-449", "*.example.org:450-500"]);
    let sandbox = offline(Some(&owner));
    assert!(request(&sandbox, "api.example.org:400-500", Allow).is_ok());
    assert!(request(&sandbox, "*.example.org:400-500", Allow).is_err());
    for pattern in ["[a]:443", "[a-z]:443"] {
        assert!(
            request(&offline(None), pattern, Allow).is_err(),
            "{pattern}"
        );
    }
    denied_by_owner(&sandbox, "api.example.org:400-501");
}

#[test]
fn original_denials_cover_inner_addresses_ports_and_mapped_ipv4() {
    for (deny, target) in [
        ("192.168.0.42/32:443", "192.168.0.0/24:443"),
        ("192.168.0.137:443", "192.168.0.0/24:442-444"),
        ("192.168.0.0/24:443", "192.168.0.99:443"),
        ("[fd12::7/128]:80", "[fd12::/48]:79-81"),
        ("8.8.8.8:443", "[::ffff:808:800/120]:443"),
        ("8.8.8.8/32:443", "[::ffff:808:800/120]:443"),
        ("private.example.org:8443", "private.example.org:1-65535"),
    ] {
        let sandbox = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .net(deny, Deny)
            .build()
            .unwrap();
        assert!(
            matches!(
                request(&sandbox, target, Allow),
                Err(RunError::AccessConflict)
            ),
            "{deny} {target}"
        );
    }
}

#[test]
fn overlapping_batch_has_disjoint_deltas_and_cannot_overrule_itself() {
    let sandbox = offline(None);
    let batch = || {
        sandbox
            .command("client")
            .request()
            .net("192.168.0.0/24:80-82", Allow)
    };
    for deny in ["192.168.0.42:82", "192.168.0.0/25:81-444", "192.168.0.0/16"] {
        assert!(matches!(
            batch().net(deny, Deny).build(),
            Err(RunError::AccessConflict)
        ));
    }
    let req = batch()
        .net("192.168.0.0/24:80-82", Allow)
        .net("192.168.0.128/25:82-83", Allow)
        .net("[fd12::/48]:443", Allow)
        .net("[FD12:0000::/48]:443", Allow)
        .build()
        .unwrap();
    assert_eq!(req.changes().len(), 3);
    assert_eq!(req.additional().network().len(), 3);
    let expected = [
        "192.168.0.0/24:80-82",
        "192.168.0.128/25:83",
        "[fd12::/48]:443",
    ];
    for target in expected {
        assert!(
            req.additional()
                .network()
                .iter()
                .any(|cap| cap.endpoint() == target),
            "{target}"
        );
    }
    let narrowed = req
        .narrow(
            PermissionSet::new()
                .with_network(cageforge::NetworkCapability::new(expected[1]).unwrap()),
        )
        .unwrap();
    let network = narrowed.proposed_policy().network();
    assert_eq!(
        network.decision_for_domain("192.168.0.128:83").unwrap(),
        NetworkDecision::Allow
    );
    for host in ["192.168.0.128:82", "192.168.0.127:83", "[fd12::1]:443"] {
        assert_eq!(
            network.decision_for_domain(host).unwrap(),
            NetworkDecision::Deny
        );
    }
    let json: serde_json::Value = serde_json::from_str(&req.review_json().unwrap()).unwrap();
    assert_eq!(json["network_request"].as_array().unwrap().len(), 3);
}

#[test]
fn revocation_reports_only_open_addresses_and_ports() {
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .net("10.0.0.0/24:80-89", Allow)
        .net("10.0.0.128/25", Deny)
        .net("10.0.0.0/25:85", Deny)
        .build()
        .unwrap();
    let req = request(&sandbox, "10.0.0.0/24", Deny).unwrap();
    assert_eq!(
        req.revoked()
            .network()
            .iter()
            .map(|e| e.endpoint())
            .collect::<Vec<_>>(),
        ["10.0.0.0/25:80-84", "10.0.0.0/25:86-89"]
    );
    assert!(matches!(
        request(&sandbox, "10.0.0.128/25:80-89", Deny),
        Err(RunError::AccessConflict)
    ));
    assert!(matches!(
        request(&sandbox, "10.0.0.0/24:85", Deny),
        Err(RunError::AccessConflict)
    ));
}

#[test]
fn full_prefix_is_never_expanded_into_local_exceptions() {
    for (target, public, private) in [
        ("0.0.0.0/0:443", "8.8.8.8:443", "192.168.1.1:443"),
        ("[::/0]:443", "[2606:4700::1111]:443", "[fd12::1]:443"),
    ] {
        let req = request(&offline(None), target, Allow).unwrap();
        let policy = req.proposed_policy().network();
        assert_eq!(policy.domains().len(), 1);
        assert_eq!(policy.domains()[0].pattern(), target);
        assert_eq!(
            policy
                .decision_for_domain_with_resolved_ips(public, &[])
                .unwrap(),
            NetworkDecision::Allow
        );
        assert_eq!(
            policy
                .decision_for_domain_with_resolved_ips(private, &[])
                .unwrap(),
            NetworkDecision::Deny
        );
        for change in req.changes() {
            let PermissionChange::Domain { domain, .. } = change else {
                panic!()
            };
            let part = cageforge::DomainRule::new(domain, Allow).unwrap();
            assert!(
                !part.matches(
                    private
                        .split_once(":443")
                        .unwrap()
                        .0
                        .trim_matches(['[', ']'])
                )
            );
        }
    }
}

#[test]
fn saved_decision_binds_canonical_prefix_interval_and_owner() {
    use cageforge::{ApprovalConfig, ApprovalPersistence, ApprovalTimeoutAction, PermissionStore};
    let root = tempfile::tempdir().unwrap();
    let tool = root.path().join("test-executable");
    std::fs::write(&tool, "fixed").unwrap();
    let store = PermissionStore::open(root.path().join("network.json")).unwrap();
    let config = ApprovalConfig::new(
        PermissionMode::OnDemand,
        10_000,
        ApprovalTimeoutAction::Deny,
        ApprovalPersistence::Persistent,
    )
    .unwrap();
    let prepare = |target: &str, owner: &str| {
        Sandbox::builder()
            .approval_config(config)
            .ceiling(&ceiling(&[owner]))
            .build()
            .unwrap()
            .one_shot()
            .command(&tool)
            .request()
            .net(target, Allow)
            .build()
            .unwrap()
    };
    let owner = "fd12::/16";
    let original = prepare("[fd12::/48]:443-444", owner);
    let grant = GrantAuthority::new()
        .approve(&original, PermissionScope::Persistent)
        .unwrap();
    store.put(&grant, &original).unwrap();
    let same = prepare("[FD12:0:0::/48]:0443-444", owner);
    assert!(store.get(&same).unwrap().is_some());
    for changed in [
        prepare("[fd12::/47]:443-444", owner),
        prepare("[fd12::/48]:443-445", owner),
        prepare("[fd12::/48]:443-444", "fd12::/24"),
        prepare("[fd12:0:1::/48]:443-444", owner),
    ] {
        assert!(store.get(&changed).unwrap().is_none());
    }
}

#[test]
fn generated_approvals_match_each_cell_in_a_small_address_space() {
    // Build the reference set directly from integers. No prefix matcher,
    // sort order or interval union from the implementation is used here.
    let mut seed = 0xda657a13_u32;
    let mut next = || {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        seed >> 16
    };
    for iteration in 0..32 {
        let mut sandbox = Sandbox::builder().approval(PermissionMode::OnDemand);
        let mut open = [[false; 8]; 16];
        let mut blocked = [[false; 8]; 16];
        for _ in 0..18 {
            let size = 1 << (next() % 4);
            let first = (next() % 16) / size * size;
            let lo = next() % 8;
            let hi = lo + next() % (8 - lo);
            let deny = iteration % 2 == 0 && next() % 4 == 0;
            let target = format!(
                "10.2.3.{first}/{}:{}-{}",
                32 - size.trailing_zeros(),
                80 + lo,
                80 + hi
            );
            sandbox = sandbox.net(target, if deny { Deny } else { Allow });
            let marked = if deny { &mut blocked } else { &mut open };
            for row in &mut marked[first as usize..(first + size) as usize] {
                row[lo as usize..=hi as usize].fill(true);
            }
        }
        let sandbox = sandbox.build().unwrap();
        let target = "10.2.3.0/28:80-87";
        for after in [Allow, Deny] {
            let result = request(&sandbox, target, after);
            let mut expected = [[false; 8]; 16];
            for i in 0..16 {
                for j in 0..8 {
                    let before = open[i][j] && !blocked[i][j];
                    expected[i][j] = (after == Allow) != before;
                }
            }
            if after == Allow && blocked.iter().flatten().any(|d| *d)
                || !expected.iter().flatten().any(|d| *d)
            {
                assert!(matches!(result, Err(RunError::AccessConflict)));
                continue;
            }
            let proposal = result.unwrap();
            let mut actual = [[false; 8]; 16];
            for change in proposal.changes() {
                let PermissionChange::Domain {
                    domain,
                    after: reported,
                    ..
                } = change
                else {
                    panic!()
                };
                assert_eq!(after, *reported);
                let rule = cageforge::DomainRule::new(domain, after).unwrap();
                let (std::net::IpAddr::V4(ip), len) = rule.ip_prefix().unwrap() else {
                    panic!()
                };
                assert!(len >= 28);
                assert_eq!(ip.octets()[..3], [10, 2, 3]);
                let first = usize::from(ip.octets()[3]);
                for row in &mut actual[first..first + (1 << (32 - len))] {
                    for port in rule.port_range().unwrap() {
                        let entry = &mut row[usize::from(port - 80)];
                        assert!(!*entry, "duplicate delta in {domain}");
                        *entry = true;
                    }
                }
            }
            assert_eq!(actual, expected, "iteration {iteration}, {after:?}");
        }
    }
}

#[test]
fn ambiguous_lexical_ip_patterns_never_justify_a_prefix_grant() {
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .net("192.168.0.4?:443", Deny)
        .net("*.example.org:80", Deny)
        .build()
        .unwrap();
    assert!(matches!(
        request(&sandbox, "192.168.0.0/24:443", Allow),
        Err(RunError::Policy(cageforge::PolicyError::InvalidRule { .. }))
    ));
    assert!(request(&sandbox, "192.168.0.0/24:80", Allow).is_ok());
    assert!(matches!(
        request(&sandbox, "192.168.0.42:443", Allow),
        Err(RunError::AccessConflict)
    ));
    assert!(request(&sandbox, "192.168.0.52:443", Allow).is_ok());
}

#[test]
fn preflight_can_narrow_slices_from_both_layers_without_restoring_denied_neighbors() {
    let owner = PolicyCeiling::builder()
        .net("10.0.0.0/24:80-84", Allow)
        .net("10.0.0.128/25:82", Deny)
        .build()
        .unwrap();
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::Preflight)
        .net("10.0.0.0/16:80-85", Allow)
        .net("10.0.0.0/25:82", Deny)
        .ceiling(&owner)
        .build()
        .unwrap();
    let req = sandbox.command("client").request().build().unwrap();
    let capabilities = req.permissions().capabilities();
    assert_eq!(
        req.current_permissions().unwrap().network(),
        capabilities.network()
    );
    let mut observed = [[false; 6]; 256];
    for cap in capabilities.network() {
        let rule = cageforge::DomainRule::new(cap.endpoint(), Allow).unwrap();
        let (std::net::IpAddr::V4(ip), len) = rule.ip_prefix().unwrap() else {
            panic!()
        };
        assert!(len >= 24);
        let first = usize::from(ip.octets()[3]);
        for item in &mut observed[first..first + (1 << (32 - len))] {
            for port in rule.port_range().unwrap() {
                item[usize::from(port - 80)] = true;
            }
        }
    }
    assert_eq!(observed, [[true, true, false, true, true, false]; 256]);
    let piece = capabilities
        .network()
        .iter()
        .find(|cap| cap.endpoint().ends_with(":80-81"))
        .unwrap();
    let selected = PermissionSet::new()
        .with_child_process(capabilities.child_processes()[0].clone())
        .with_network(piece.clone());
    let narrow = req.narrow(selected).unwrap();
    assert_eq!(
        narrow.permissions().capabilities().network(),
        std::slice::from_ref(piece)
    );
    let policy = narrow.proposed_policy().network();
    let rule = cageforge::DomainRule::new(piece.endpoint(), Allow).unwrap();
    for address in ["10.0.0.4", "10.0.0.140", "10.0.1.2"] {
        for port in [79, 80, 81, 82, 83, 84, 85] {
            let target = format!("{address}:{port}");
            assert_eq!(
                policy.decision_for_domain(&target).unwrap() == NetworkDecision::Allow,
                rule.matches(address) && (80..=81).contains(&port),
                "{target}"
            );
        }
    }
}

#[test]
fn preflight_never_promotes_blocked_private_addresses_into_new_local_exceptions() {
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::Preflight)
        .net("0.0.0.0/0:443", Allow)
        .ceiling(&ceiling(&["192.168.0.0/24:443", "8.8.8.0/24:443"]))
        .build()
        .unwrap();
    let req = sandbox.command("client").request().build().unwrap();
    let caps = req.permissions().capabilities();
    assert_eq!(caps.network().len(), 1);
    assert_eq!(caps.network()[0].endpoint(), "8.8.8.0/24:443");
    let selected = PermissionSet::new()
        .with_child_process(caps.child_processes()[0].clone())
        .with_network(cageforge::NetworkCapability::new("192.168.0.0/24:443").unwrap());
    assert!(matches!(
        req.narrow(selected),
        Err(RunError::AccessConflict)
    ));
}

#[test]
fn localhost_needs_an_exact_exception_at_every_port_and_in_each_owner_layer() {
    let wildcard = ceiling(&["*"]);
    let exception = ceiling(&["*", "localhost:443"]);
    let both = wildcard.intersect(&exception);
    for owner in [&wildcard, &both] {
        denied_by_owner(&offline(Some(owner)), "localhost:443");
    }
    let sandbox = offline(Some(&exception));
    denied_by_owner(&sandbox, "localhost:443-444");
    assert!(request(&sandbox, "localhost:443", Allow).is_ok());

    let sandbox = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .net("*", Allow)
        .net("localhost:443", Allow)
        .build()
        .unwrap();
    let req = request(&sandbox, "localhost:443-444", Allow).unwrap();
    assert_eq!(req.additional().network().len(), 1);
    assert_eq!(req.additional().network()[0].endpoint(), "localhost:444");
    let base = Sandbox::builder()
        .approval(PermissionMode::Preflight)
        .net("localhost:443-444", Allow)
        .ceiling(&exception)
        .build()
        .unwrap();
    let review = base.command("client").request().build().unwrap();
    let shown = review.permissions().capabilities().network();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].endpoint(), "localhost:443");
}

#[test]
fn mapped_ipv6_grants_also_check_ipv4_text_denials_at_inner_ports() {
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .net("8.8.8.4?:443", Deny)
        .build()
        .unwrap();
    for rule in ["[::ffff:8.8.8.42]:442-444", "[::ffff:8.8.8.42/128]:442-444"] {
        assert!(matches!(
            request(&sandbox, rule, Allow),
            Err(RunError::AccessConflict)
        ));
    }
    // The text match varies inside this /120. Refuse the whole request
    // when no single verdict can prove all points are eligible.
    assert!(matches!(
        request(&sandbox, "[::ffff:8.8.8.0/120]:442-444", Allow),
        Err(RunError::Policy(cageforge::PolicyError::InvalidRule { .. }))
    ));
    assert!(request(&sandbox, "[::ffff:8.8.8.52]:442-444", Allow).is_ok());
    assert!(request(&sandbox, "[::ffff:8.8.8.0/120]:444", Allow).is_ok());
    let owner = PolicyCeiling::builder()
        .net("[::ffff:8.8.8.0/120]:442-444", Allow)
        .net("8.8.8.4?:443", Deny)
        .build()
        .unwrap();
    denied_by_owner(&offline(Some(&owner)), "[::ffff:8.8.8.42]:442-444");
}

#[test]
fn nested_intervals_require_a_change_per_selector_and_consistent_access() {
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .net("8.8.8.0/24:1-1024", Allow)
        .build()
        .unwrap();
    let batch = || {
        let mut request = sandbox.command("client").request();
        for end in 1025..=2048 {
            request = request.net(format!("8.8.8.0/24:1-{end}"), Allow);
        }
        request
    };
    for (rule, access) in [
        ("8.8.8.0/24:2-1024", Allow), // Already open even though the batch adds ports.
        ("8.8.8.0/24:512", Deny),     // Intersects at a previously open port.
        ("8.8.8.4:2048", Deny),       // Intersects only the final endpoint.
    ] {
        assert!(matches!(
            batch().net(rule, access).build(),
            Err(RunError::AccessConflict)
        ));
    }
    let review = batch().build().unwrap();
    let mut ports = std::collections::BTreeSet::new();
    for addition in review.additional().network() {
        let rule = cageforge::DomainRule::new(addition.endpoint(), Allow).unwrap();
        assert_eq!(rule.host(), "8.8.8.0/24");
        for port in rule.port_range().unwrap() {
            assert!(ports.insert(port));
        }
    }
    assert!(ports.into_iter().eq(1025..=2048));
}

#[test]
fn approval_mode_precedes_network_grant_checks_but_not_invalid_requests() {
    use cageforge::{PermissionError, PreflightAccessError, PreflightError};
    let owner = PolicyCeiling::builder().offline().build().unwrap();
    for mode in [PermissionMode::Disabled, PermissionMode::Preflight] {
        let sandbox = Sandbox::builder()
            .approval(mode)
            .offline()
            .ceiling(&owner)
            .build()
            .unwrap();
        let command = || sandbox.command("client").request();
        assert_eq!(command().build().is_ok(), mode == PermissionMode::Preflight);
        for target in ["example.org:443", "8.8.8.0/24:442-444"] {
            assert!(matches!(
                command().net(target, Allow).build(),
                Err(RunError::Approval(PreflightAccessError::EscalationDisabled))
            ));
            assert!(matches!(
                command().net(target, Deny).build(),
                Err(RunError::AccessConflict)
            ));
            assert!(matches!(
                command().net(target, Allow).net(target, Deny).build(),
                Err(RunError::AccessConflict)
            ));
            assert!(matches!(
                command().net(target, Allow).reason("bad\nreason").build(),
                Err(RunError::Preflight(PreflightError::Permission(
                    PermissionError::InvalidEscalationReason
                )))
            ));
        }
        assert!(matches!(
            command().net("8.8.8.0/33:443", Allow).build(),
            Err(RunError::Policy(_))
        ));
    }
}
