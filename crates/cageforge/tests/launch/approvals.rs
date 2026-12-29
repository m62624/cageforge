// SPDX-License-Identifier: Apache-2.0

//! Check the public request boundary without starting a native process.

use cageforge::{
    Access, ApprovalConfig, ApprovalPersistence, ApprovalTimeoutAction, GrantAuthority,
    PermissionMode, PermissionScope, PermissionStore, PolicyCeiling, PreflightError, RunError,
    Sandbox,
};

fn reviewed(mode: PermissionMode, lifetime: ApprovalPersistence) -> Sandbox {
    let settings = ApprovalConfig::new(mode, 10000, ApprovalTimeoutAction::Deny, lifetime).unwrap();
    Sandbox::builder()
        .approval_config(settings)
        .build()
        .unwrap()
}

#[test]
fn owner_assignments_are_private_but_bound_to_each_approval() {
    use cageforge::{EnvironmentSpec, SandboxPolicy};
    use std::ffi::OsString;

    let build = |value: OsString| {
        let owner = PolicyCeiling::new(
            SandboxPolicy::full_access(),
            EnvironmentSpec::inherit_all()
                .with_var("TOKEN", value)
                .unwrap(),
        );
        let layer = owner.layers().next().unwrap();
        assert!(!format!("{owner:?} {layer:#?}").contains("owner-secret"));
        let request = Sandbox::builder()
            .ceiling(&owner)
            .approval(PermissionMode::Preflight)
            .build()
            .unwrap()
            .command("reader")
            .request()
            .build()
            .unwrap();
        assert!(!request.review_json().unwrap().contains("owner-secret"));
        request
    };
    let first = build("owner-secret-a".into());
    assert_eq!(
        first.permissions().grant_id(),
        build("owner-secret-a".into()).permissions().grant_id()
    );
    assert_ne!(
        first.permissions().grant_id(),
        build("owner-secret-b".into()).permissions().grant_id()
    );
    #[cfg(unix)]
    let native = {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(vec![0xff])
    };
    #[cfg(windows)]
    let native = {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[0xd800])
    };
    #[cfg(any(unix, windows))]
    assert_ne!(
        build(native.clone()).permissions().grant_id(),
        build(native.to_string_lossy().into_owned().into())
            .permissions()
            .grant_id()
    );
}

#[test]
fn a_program_name_alone_can_only_receive_a_launch_grant() {
    let sandbox = reviewed(PermissionMode::Preflight, ApprovalPersistence::Persistent);
    let request = sandbox
        .one_shot()
        .command("reader")
        .request()
        .build()
        .unwrap();
    let host = GrantAuthority::new();
    assert!(!request.can_remember());
    assert!(matches!(
        host.approve(&request, PermissionScope::Persistent),
        Err(RunError::ScopeMismatch)
    ));
    let grant = host.approve(&request, PermissionScope::Launch).unwrap();
    assert_eq!(grant.scope(), PermissionScope::Launch);
}

#[test]
fn a_queued_request_keeps_its_approval_deadline() {
    let settings = ApprovalConfig::new(
        PermissionMode::Preflight,
        1,
        ApprovalTimeoutAction::Deny,
        ApprovalPersistence::Launch,
    )
    .unwrap();
    let sandbox = Sandbox::builder()
        .approval_config(settings)
        .build()
        .unwrap();
    let pending = sandbox.command("reader").request().build().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let narrow = pending
        .narrow(pending.permissions().capabilities().clone())
        .unwrap();
    assert!(matches!(
        GrantAuthority::new().approve(&narrow, PermissionScope::Launch),
        Err(RunError::Preflight(PreflightError::ApprovalTimeout))
    ));
    assert!(matches!(
        GrantAuthority::new().approve(&pending, PermissionScope::Launch),
        Err(RunError::Preflight(PreflightError::ApprovalTimeout))
    ));
}

#[test]
fn approval_modes_and_launch_lifetimes_are_independent() {
    use PermissionMode::*;
    let root = tempfile::tempdir().unwrap();
    for (mode, preflight, additions) in [
        (Disabled, false, false),
        (Preflight, true, false),
        (OnDemand, false, true),
        (PreflightAndOnDemand, true, true),
    ] {
        let sandbox = reviewed(mode, ApprovalPersistence::Launch);
        let request = || sandbox.one_shot().command("reader").request();
        assert_eq!(request().build().is_ok(), preflight);
        let extra = request().path(root.path(), Access::Read).build();
        assert_eq!(extra.is_ok(), additions, "{mode:?}");
        if let Ok(extra) = extra {
            for scope in [PermissionScope::Session, PermissionScope::Persistent] {
                assert!(matches!(
                    GrantAuthority::new().approve(&extra, scope),
                    Err(RunError::ScopeMismatch)
                ));
            }
            assert!(
                GrantAuthority::new()
                    .approve(&extra, PermissionScope::Launch)
                    .is_ok()
            );
        }
    }
}

#[test]
fn on_demand_file_requests_preserve_initial_denials_and_owner_limits() {
    use cageforge::FilesystemDecision;

    let root = tempfile::tempdir().unwrap();
    let [project, reports, secrets, other] =
        ["project", "reports", "secrets", "other"].map(|name| root.path().join(name));
    for dir in [&project, &reports, &secrets, &other] {
        std::fs::create_dir(dir).unwrap();
    }
    let owner = PolicyCeiling::builder()
        .path(&project, Access::ReadWrite)
        .path(&reports, Access::Read)
        .net("github.com:443", cageforge::DomainAccess::Allow)
        .build()
        .unwrap();
    let sandbox = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .path(&project, Access::Read)
        .path(&secrets, Access::Deny)
        .ceiling(&owner)
        .build()
        .unwrap();
    let plan = || sandbox.command("agent").plan().unwrap();
    let request = |path, access| plan().request().path(path, access).build();
    let host = GrantAuthority::new();
    for (path, access) in [(&project, Access::ReadWrite), (&reports, Access::Read)] {
        let change = request(path, access).unwrap();
        let files = change.proposed_policy().filesystem();
        assert_eq!(
            files.access_for_path(path, sandbox.context()).unwrap(),
            FilesystemDecision::from(access)
        );
        let grant = host.approve(&change, PermissionScope::Launch).unwrap();
        assert_eq!(grant.scope(), PermissionScope::Launch);
    }
    assert_eq!(super::access(&plan(), &project), FilesystemDecision::Read);
    assert_eq!(super::access(&plan(), &reports), FilesystemDecision::Deny);
    for (path, access) in [(&reports, Access::ReadWrite), (&other, Access::Read)] {
        assert!(matches!(
            request(path, access),
            Err(RunError::CeilingExceeded {
                field: "filesystem.paths"
            })
        ));
    }
    assert!(matches!(
        request(&secrets, Access::Read),
        Err(RunError::AccessConflict)
    ));
}

#[cfg(feature = "config")]
#[test]
fn on_demand_network_limits_match_in_the_builder_and_toml() {
    use cageforge::{Config, DomainAccess};

    let dir = tempfile::tempdir().unwrap();
    let config = Config::from_toml(
        r#"
        [profiles.base]
        approval.mode = "on-demand"
        filesystem.paths = [{ path = ".", access = "read" }]
        network.mode = "disabled"

        [profiles.paths]
        inherits = ["base"]
        ceiling = "paths"
        [ceilings.paths.filesystem]
        paths = [{ path = ".", access = "read" }]

        [profiles.github]
        inherits = ["base"]
        ceiling = "github"
        [ceilings.github.network]
        mode = "enabled"
        domains = [{ pattern = "github.com:443", access = "allow" }]

        [profiles.offline]
        inherits = ["base"]
        ceiling = "offline"
        [ceilings.offline.network]
        mode = "disabled"
        "#,
    )
    .unwrap();
    let paths = PolicyCeiling::builder().path(dir.path(), Access::Read);
    let github = PolicyCeiling::builder().net("github.com:443", DomainAccess::Allow);
    let offline = PolicyCeiling::builder().offline();
    for (name, ceiling, allowed) in [
        ("base", None, [true, true, true]),
        ("paths", Some(paths), [true, true, true]),
        ("github", Some(github), [true, false, false]),
        ("offline", Some(offline), [false, false, false]),
    ] {
        let mut builder = Sandbox::builder()
            .approval(PermissionMode::OnDemand)
            .path(dir.path(), Access::Read)
            .offline();
        if let Some(limit) = ceiling {
            builder = builder.ceiling(&limit.build().unwrap());
        }
        let profile = config.resolve(name).unwrap();
        let toml = Sandbox::from_profile(&profile, dir.path(), None).unwrap();
        for (source, sandbox) in [("builder", builder.build().unwrap()), ("toml", toml)] {
            let plan = sandbox.command("agent").plan().unwrap();
            assert_eq!(plan.ceiling_sources().count(), usize::from(name != "base"));
            check_destinations(&sandbox, source, name, allowed);
        }
    }
}

#[cfg(feature = "config")]
fn check_destinations(sandbox: &Sandbox, source: &str, profile: &str, allowed: [bool; 3]) {
    use cageforge::{DomainAccess, NetworkDecision, NetworkRoute};

    let host = GrantAuthority::new();
    let targets = ["github.com:443", "github.com:80", "google.com:443"];
    for (target, permitted) in targets.into_iter().zip(allowed) {
        let result = sandbox
            .command("agent")
            .request()
            .net(target, DomainAccess::Allow)
            .build();
        match result {
            Ok(change) => {
                assert!(
                    permitted,
                    "{source} {profile} unexpectedly allowed {target}"
                );
                assert_eq!(change.current_route(), NetworkRoute::Offline);
                assert_eq!(change.proposed_route(), NetworkRoute::Proxy);
                let net = change.proposed_policy().network();
                for endpoint in targets {
                    let expected = if endpoint == target {
                        NetworkDecision::Allow
                    } else {
                        NetworkDecision::Deny
                    };
                    assert_eq!(net.decision_for_domain(endpoint).unwrap(), expected);
                }
                let grant = host.approve(&change, PermissionScope::Launch).unwrap();
                assert_eq!(grant.scope(), PermissionScope::Launch);
            }
            Err(RunError::CeilingExceeded {
                field: "network.domains",
            }) if !permitted => {}
            Err(error) => panic!("{source} {profile} rejected {target} with {error:?}"),
        }
        assert_eq!(sandbox.network_route(), NetworkRoute::Offline);
    }
}

#[test]
fn host_must_approve_the_exact_request_after_narrowing() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let sandbox = reviewed(PermissionMode::OnDemand, ApprovalPersistence::Session);
    let request = || sandbox.one_shot().command("reader").request();
    let original = request()
        .paths([a.path(), b.path(), a.path()], Access::Read)
        .reason("  данные  ")
        .build()
        .unwrap();
    assert_eq!(original.additional().filesystem().len(), 2);
    assert_eq!(original.reason(), Some("данные"));
    let subset = request().path(a.path(), Access::Read).build().unwrap();
    let narrowed = original.narrow(subset.additional().clone()).unwrap();
    assert_eq!(narrowed.additional(), subset.additional());
    let grant = GrantAuthority::new()
        .approve(&narrowed, PermissionScope::Launch)
        .unwrap();
    assert!(matches!(
        subset.authorize(grant),
        Err(RunError::ForeignGrant)
    ));
    assert!(request().path(a.path(), Access::Deny).build().is_err());
    assert!(
        request()
            .path(a.path(), Access::Read)
            .path(a.path(), Access::ReadWrite)
            .build()
            .is_err()
    );
    assert!(
        request()
            .path(a.path(), Access::Read)
            .reason("data\n")
            .build()
            .is_err()
    );
}

#[test]
fn initial_missing_program_and_removal_after_review_are_distinct() {
    let sandbox = reviewed(PermissionMode::Preflight, ApprovalPersistence::Launch);
    let root = tempfile::tempdir().unwrap();
    let program = root.path().canonicalize().unwrap().join("reader");
    let request = || sandbox.one_shot().command(&program).request().build();
    assert!(matches!(request(), Err(RunError::ApprovalProgramNotFound)));
    std::fs::write(&program, b"reader").unwrap();
    let pending = request().unwrap();
    let grant = GrantAuthority::new()
        .approve(&pending, PermissionScope::Launch)
        .unwrap();
    std::fs::remove_file(&program).unwrap();
    assert!(matches!(
        pending.authorize(grant),
        Err(RunError::TargetChanged)
    ));
}

#[test]
fn an_explicit_deny_and_a_replaced_file_still_block_use() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("data");
    std::fs::write(&file, "original").unwrap();
    let forbidden = Sandbox::builder()
        .approval(PermissionMode::OnDemand)
        .path(root.path(), Access::Deny)
        .build()
        .unwrap();
    assert!(
        forbidden
            .one_shot()
            .command("reader")
            .request()
            .path(&file, Access::Read)
            .build()
            .is_err()
    );
    let sandbox = reviewed(PermissionMode::OnDemand, ApprovalPersistence::Session);
    let request = sandbox
        .one_shot()
        .command("reader")
        .request()
        .path(&file, Access::Read)
        .build()
        .unwrap();
    let grant = GrantAuthority::new()
        .approve(&request, PermissionScope::Launch)
        .unwrap();
    std::fs::rename(&file, root.path().join("moved")).unwrap();
    std::fs::write(&file, "different").unwrap();
    assert!(matches!(
        request.authorize(grant),
        Err(RunError::TargetChanged)
    ));
}

#[test]
fn persistent_approval_keeps_secrets_out_of_storage_and_checks_revocation() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("store.json");
    let store = PermissionStore::open(&file).unwrap();
    let sandbox = reviewed(PermissionMode::OnDemand, ApprovalPersistence::Persistent);
    let tool = root.path().join("test-executable");
    std::fs::write(&tool, b"sample").unwrap();
    let build = |arg: &str, reason: &str| {
        sandbox
            .one_shot()
            .command(&tool)
            .arg(arg)
            .request()
            .path(root.path(), Access::Read)
            .reason(reason)
            .build()
            .unwrap()
    };
    let request = build("private-arg", "sensitive reason");
    assert!(request.can_remember());
    let grant = GrantAuthority::new()
        .approve(&request, PermissionScope::Persistent)
        .unwrap();
    assert_eq!(grant.scope(), PermissionScope::Persistent);
    assert!(!file.exists());
    store.put(&grant, &request).unwrap();
    let json = std::fs::read_to_string(&file).unwrap();
    assert!(!json.contains("private-arg") && !json.contains("sensitive reason"));
    let other = build("private-arg", "  ");
    assert!(other.reason().is_none());
    assert_eq!(
        other.permissions().grant_id(),
        request.permissions().grant_id()
    );
    assert!(store.get(&build("changed", "")).unwrap().is_none());
    let fresh = store.get(&other).unwrap().unwrap();
    assert!(matches!(
        request.authorize(fresh),
        Err(RunError::ForeignGrant)
    ));
    store.revoke(other.permissions().grant_id()).unwrap();
    assert!(store.get(&other).unwrap().is_none());
    std::fs::write(&file, b"{").unwrap();
    assert!(store.get(&other).is_err());
}

#[cfg(feature = "config")]
#[test]
fn same_program_and_rights_do_not_share_a_decision_between_profiles_or_documents() {
    let root = tempfile::tempdir().unwrap();
    let tool = root.path().join("reader");
    std::fs::write(&tool, b"test").unwrap();
    let source = r#"
[profiles.one.approval]
mode = "preflight"
persistence = "persistent"
[profiles.two.approval]
mode = "preflight"
persistence = "persistent"
"#;
    let request = |document: &str, name: &str| {
        let profile = cageforge::Config::from_toml(document)
            .unwrap()
            .resolve(name)
            .unwrap();
        Sandbox::from_profile(&profile, root.path(), None)
            .unwrap()
            .one_shot()
            .command(&tool)
            .request()
            .build()
            .unwrap()
    };
    let store = PermissionStore::open(root.path().join("store.json")).unwrap();
    let first = request(source, "one");
    let decision = GrantAuthority::new()
        .approve(&first, PermissionScope::Persistent)
        .unwrap();
    store.put(&decision, &first).unwrap();
    assert!(store.get(&request(source, "one")).unwrap().is_some());
    assert!(store.get(&request(source, "two")).unwrap().is_none());
    assert!(
        store
            .get(&request(&format!("{source}\n# changed"), "one"))
            .unwrap()
            .is_none()
    );
}
