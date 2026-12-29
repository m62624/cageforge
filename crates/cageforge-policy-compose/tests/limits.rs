// SPDX-License-Identifier: Apache-2.0

use std::net::SocketAddr;
use std::path::PathBuf;

use cageforge_command::{EnvironmentInput, EnvironmentSpec};
use cageforge_policy::{
    Access, ConnectionAuthorization, DomainAccess, FilesystemDecision, FilesystemPolicy,
    NetworkDecision, NetworkLimits, NetworkPolicy, PathResolutionContext, ResolvedNetworkTarget,
    SandboxPolicy, SystemPaths, UnixSocketMode, WindowsNamedPipeMode,
};
use cageforge_policy_compose::{CompositionError, CompositionRequest, PolicyCeiling, compose};

fn workspace() -> PathBuf {
    std::env::temp_dir().join("cageforge-limits")
}

#[test]
fn independent_path_lists_preserve_carve_outs_and_bind_runtime_separately() {
    let app = workspace().join("app");
    let system = workspace().join("trusted");
    let private = app.join("private");
    let second = workspace().join("other");
    let first = PolicyCeiling::builder()
        .paths([&app, &second], Access::ReadWrite)
        .path(&private, Access::Deny)
        .build()
        .unwrap();
    let second = PolicyCeiling::builder()
        .path(&app, Access::Read)
        .system(SystemPaths::custom([&system]))
        .build()
        .unwrap();
    for limits in [first.intersect(&second), second.intersect(&first)] {
        let bound = limits
            .resolve_system(|set| {
                assert_eq!(*set, SystemPaths::Standard);
                Ok(vec![system.clone()])
            })
            .unwrap();
        let policy = SandboxPolicy::full_access();
        let env = EnvironmentSpec::inherit_core();
        let request = CompositionRequest::new(&policy, &env, &bound);
        assert_eq!(request.policy(), &policy);
        assert_eq!(request.environment(), &env);
        assert_eq!(request.ceiling(), &bound);
        assert!(request.workspace_roots().is_none());
        assert!(request.external_owner().is_none());
        let effective = compose(request).unwrap();
        let context = effective
            .path_context(
                &PathResolutionContext::new()
                    .with_minimal_path(workspace().join("other"))
                    .unwrap(),
            )
            .unwrap();
        for (path, access) in [
            (private.join("file"), FilesystemDecision::Deny),
            (app.join("file"), FilesystemDecision::Read),
            (system.join("exe"), FilesystemDecision::Read),
            (workspace().join("other"), FilesystemDecision::Deny),
        ] {
            assert_eq!(
                effective
                    .filesystem()
                    .access_for_path(&path, &context)
                    .unwrap(),
                access
            );
        }
        assert_eq!(effective.filesystem().lowering().layers().len(), 3);
    }
}

#[test]
fn destination_intersection_checks_every_port_and_the_exact_resolved_address() {
    let wildcard = PolicyCeiling::builder()
        .net("**.example.com", DomainAccess::Allow)
        .net("private.example.com:443", DomainAccess::Deny)
        .build()
        .unwrap();
    let named = PolicyCeiling::builder()
        .net("private.example.com:443-445", DomainAccess::Allow)
        .net("other.test", DomainAccess::Allow)
        .build()
        .unwrap();
    let env = EnvironmentSpec::empty();
    let policy = SandboxPolicy::full_access();
    for limits in [wildcard.intersect(&named), named.intersect(&wildcard)] {
        let effective = compose(CompositionRequest::new(&policy, &env, &limits)).unwrap();
        let network = effective.network();
        assert_eq!(network.lowering().layers().len(), 3);
        for (name, expected) in [
            ("private.example.com:443", NetworkDecision::Deny),
            ("PRIVATE.example.com:444", NetworkDecision::Allow),
            ("private.example.com:446", NetworkDecision::Deny),
            ("other.test:443", NetworkDecision::Deny),
            ("api.example.com:444", NetworkDecision::Deny),
        ] {
            assert_eq!(network.decision_for_domain(name).unwrap(), expected);
        }
        let allowed = SocketAddr::from(([8, 8, 8, 8], 444));
        let foreign = SocketAddr::from(([8, 8, 4, 4], 444));
        let local = SocketAddr::from(([127, 0, 0, 1], 444));
        let target = ResolvedNetworkTarget::new("private.example.com", [allowed]).unwrap();
        assert!(matches!(
            network.authorize_connection(&target, allowed).unwrap(),
            ConnectionAuthorization::Allowed(_)
        ));
        assert_eq!(
            network.authorize_connection(&target, foreign).unwrap(),
            ConnectionAuthorization::Denied
        );
        let mixed = ResolvedNetworkTarget::new("private.example.com", [allowed, local]).unwrap();
        assert_eq!(
            network.authorize_connection(&mixed, allowed).unwrap(),
            ConnectionAuthorization::Denied
        );
    }
}

#[test]
fn a_finite_ceiling_checks_the_effective_route() {
    let limits = NetworkLimits {
        bytes: std::num::NonZeroU64::new(100),
        connections: None,
    };
    let owner = PolicyCeiling::builder()
        .network_limits(limits)
        .build()
        .unwrap();
    let direct = SandboxPolicy::full_access();
    let env = EnvironmentSpec::empty();
    let compose_owner =
        |ceiling: &PolicyCeiling| compose(CompositionRequest::new(&direct, &env, ceiling));
    assert_eq!(
        compose_owner(&owner).unwrap_err(),
        CompositionError::NetworkLimitsRequireProxy
    );
    for restriction in [
        PolicyCeiling::builder().offline().build().unwrap(),
        PolicyCeiling::builder()
            .net("example.org:443", DomainAccess::Allow)
            .build()
            .unwrap(),
    ] {
        for ceiling in [owner.intersect(&restriction), restriction.intersect(&owner)] {
            let sandbox = compose_owner(&ceiling).unwrap();
            assert_eq!(sandbox.network().network_limits(), limits);
        }
    }
}

#[test]
fn unix_socket_and_pipe_restrictions_remain_mandatory_in_each_layer() {
    let restricted = |names: &[&str], pipes| {
        let mut network = NetworkPolicy::enabled()
            .with_unix_socket_mode(UnixSocketMode::Restricted)
            .with_windows_named_pipe_mode(pipes)
            .unwrap();
        for name in names {
            network = network
                .with_unix_socket(workspace().join(name), DomainAccess::Allow)
                .unwrap();
        }
        PolicyCeiling::new(
            SandboxPolicy::new(FilesystemPolicy::unrestricted(), network),
            EnvironmentSpec::inherit_all(),
        )
    };
    let first = restricted(&["left", "both"], WindowsNamedPipeMode::OsPolicy);
    let second = restricted(&["right", "both"], WindowsNamedPipeMode::Strict);
    let policy = SandboxPolicy::full_access()
        .with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy)
        .unwrap();
    let limits = first.intersect(&second);
    let effective = compose(CompositionRequest::new(
        &policy,
        &EnvironmentSpec::inherit_all(),
        &limits,
    ))
    .unwrap();
    assert_eq!(
        effective.network().windows_named_pipe_mode(),
        WindowsNamedPipeMode::Strict
    );
    assert!(effective.network().requirements().local_ipc_rules());
    for name in ["left", "right", "both"] {
        let actual = effective
            .network()
            .decision_for_unix_socket(&workspace().join(name))
            .unwrap();
        assert_eq!(
            actual,
            if name == "both" {
                NetworkDecision::Allow
            } else {
                NetworkDecision::Deny
            }
        );
    }
}

#[test]
fn root_intersection_keeps_narrower_roots_and_never_adds_a_root() {
    let owner = || PolicyCeiling::new(SandboxPolicy::full_access(), EnvironmentSpec::inherit_all());
    let base = workspace();
    let child = base.join("child");
    let a = owner().with_workspace_roots([&base]).unwrap();
    let b = owner().with_workspace_roots([&child]).unwrap();
    let c = owner().with_workspace_roots([base.join("other")]).unwrap();
    let overlap = a.intersect(&b);
    assert_eq!(
        overlap.workspace_roots(),
        Some(std::slice::from_ref(&child))
    );
    let disjoint = overlap.intersect(&c);
    assert_eq!(disjoint.workspace_roots(), Some([].as_slice()));
    let requested = SandboxPolicy::workspace();
    let env = EnvironmentSpec::inherit_core();
    let incompatible = CompositionRequest::new(&requested, &env, &disjoint)
        .with_workspace_roots([&child])
        .unwrap();
    assert!(matches!(
        compose(incompatible),
        Err(CompositionError::WorkspaceRootNotGranted { .. })
    ));
    let sandbox = compose(CompositionRequest::new(&requested, &env, &overlap)).unwrap();
    let empty = sandbox.path_context(&PathResolutionContext::new()).unwrap();
    assert!(empty.workspace_roots().is_empty());
}

#[test]
fn environment_replacement_cannot_reintroduce_a_removed_or_changed_value() {
    let policy = SandboxPolicy::full_access();
    let without = PolicyCeiling::new(
        policy.clone(),
        EnvironmentSpec::inherit_core()
            .without_var("REMOVE")
            .unwrap(),
    );
    let with = PolicyCeiling::new(
        policy.clone(),
        EnvironmentSpec::inherit_all()
            .with_var("remove", "host")
            .unwrap()
            .with_var("KEY", "owner")
            .unwrap()
            .with_var("NEW", "extra")
            .unwrap(),
    );
    let env = EnvironmentSpec::empty()
        .with_var("REMOVE", "original")
        .unwrap()
        .with_var("KEY", "original")
        .unwrap();
    for owner in [without.intersect(&with), with.intersect(&without)] {
        let original = compose(CompositionRequest::new(&policy, &env, &owner)).unwrap();
        let changed = original.with_environment(&env.clone().with_var("PUBLIC", "value").unwrap());
        let vars = changed
            .environment()
            .apply_to(EnvironmentInput::empty())
            .unwrap();
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[std::ffi::OsStr::new("PUBLIC")], "value");
        assert!(
            original
                .environment()
                .apply_to(EnvironmentInput::empty())
                .unwrap()
                .is_empty()
        );
        let original_paths = original
            .path_context(&PathResolutionContext::new())
            .unwrap();
        assert_eq!(
            changed
                .filesystem()
                .access_for_path(&workspace(), &original_paths)
                .unwrap(),
            FilesystemDecision::Write
        );
    }
}

#[test]
fn invalid_builder_combinations_and_paths_fail_before_composition() {
    for builder in [
        PolicyCeiling::builder(),
        PolicyCeiling::builder()
            .offline()
            .net("example.com", DomainAccess::Allow),
        PolicyCeiling::builder().net("bad\0domain", DomainAccess::Deny),
        PolicyCeiling::builder().path("../parent", Access::Read),
        PolicyCeiling::builder().path("bad\0path", Access::Read),
        PolicyCeiling::builder().system(SystemPaths::custom(["relative"])),
        PolicyCeiling::builder()
            .system(SystemPaths::custom([workspace()]))
            .path(workspace(), Access::ReadWrite),
    ] {
        assert!(builder.build().is_err());
    }
}

#[test]
fn empty_lists_are_closed_and_source_metadata_preserves_omissions() {
    let files = PolicyCeiling::builder()
        .paths(std::iter::empty::<PathBuf>(), Access::Read)
        .build()
        .unwrap();
    let offline = PolicyCeiling::builder().offline().build().unwrap();
    let sources = files.intersect(&offline);
    let layers = sources.sources().collect::<Vec<_>>();
    assert_eq!(layers.len(), 2);
    assert!(layers[0].filesystem() && !layers[0].network());
    assert!(layers[1].network() && !layers[1].filesystem());
    assert!(
        layers
            .iter()
            .all(|layer| layer.name().is_none() && !layer.environment())
    );
    let policy = SandboxPolicy::full_access();
    let env = EnvironmentSpec::inherit_all();
    let effective = compose(CompositionRequest::new(&policy, &env, &sources)).unwrap();
    let context = effective
        .path_context(&PathResolutionContext::new())
        .unwrap();
    assert_eq!(
        effective
            .filesystem()
            .access_for_path(&workspace(), &context)
            .unwrap(),
        FilesystemDecision::Deny
    );
    assert_eq!(
        effective
            .network()
            .decision_for_domain("example.com")
            .unwrap(),
        NetworkDecision::Deny
    );
    assert!(sources.with_source("combined", None, true, false).is_err());
    assert!(
        PolicyCeiling::from_limits(
            None,
            None,
            Some(env.with_var("INJECT", "blocked").unwrap()),
            None,
            None
        )
        .is_err()
    );
}

#[test]
fn indexed_root_intersection_filters_siblings_and_unrelated_prefixes() {
    let roots = |prefix: &str| {
        (0..256)
            .map(|i| workspace().join(prefix).join(i.to_string()))
            .collect::<Vec<_>>()
    };
    let full = PolicyCeiling::new(SandboxPolicy::full_access(), EnvironmentSpec::empty());
    let all = roots("common");
    let expected = all
        .iter()
        .step_by(2)
        .map(|path| path.join("child"))
        .collect::<Vec<_>>();
    let a = full.clone().with_workspace_roots(all).unwrap();
    let b = full
        .with_workspace_roots(roots("common-other").into_iter().chain(expected.clone()))
        .unwrap();
    assert_eq!(a.intersect(&b).workspace_roots(), Some(expected.as_slice()));
    assert_eq!(b.intersect(&a).workspace_roots(), Some(expected.as_slice()));
}

#[test]
fn declared_layers_survive_intersection_resolution_and_reuse() {
    use cageforge_policy::Temp;
    let root = workspace();
    let restricted = root.join("project");
    let files = PolicyCeiling::builder()
        .path(&restricted, Access::Read)
        .system(SystemPaths::Minimal)
        .temp(Temp::Private)
        .build()
        .unwrap()
        .with_source("files", Some(&root), false, false)
        .unwrap()
        .with_workspace_roots([&root])
        .unwrap();
    let env = EnvironmentSpec::inherit_core()
        .without_var("PRIVATE")
        .unwrap();
    let limits = PolicyCeiling::from_limits(
        None,
        Some(NetworkPolicy::disabled()),
        Some(env.clone()),
        None,
        None,
    )
    .unwrap()
    .with_source("host", None, true, true)
    .unwrap()
    .with_workspace_roots([&restricted])
    .unwrap();
    let both = files.intersect(&limits);
    assert_eq!(
        both.workspace_roots(),
        Some(std::slice::from_ref(&restricted))
    );
    assert_eq!(both.layers().len(), 2);
    let mut layers = both.layers();
    let first = layers.next().unwrap();
    assert!(std::ptr::eq(first, files.layers().next().unwrap()));
    assert_eq!(first.source().name(), Some("files"));
    assert_eq!(first.source().base_directory(), Some(root.as_path()));
    assert!(first.source().filesystem());
    assert!(!first.source().network());
    assert_eq!(first.system(), Some(&SystemPaths::Minimal));
    assert_eq!(first.temp(), Some(Temp::Private));
    let second = layers.next().unwrap();
    assert!(second.source().network() && second.source().local_ipc());
    assert!(second.source().environment());
    assert_eq!(second.environment(), &env);
    assert_eq!(second.system(), None);
    assert_eq!(second.temp(), None);
    assert_eq!(second.policy().network(), &NetworkPolicy::disabled());
    let bound = both
        .clone()
        .resolve_system(|_| Ok(vec![root.join("system")]))
        .unwrap();
    assert_ne!(bound.layers().next().unwrap().policy(), first.policy());
    assert_eq!(files.layers().next().unwrap(), first);
    assert_eq!(limits.layers().next().unwrap(), second);
    assert_eq!(
        PolicyCeiling::intersection([files, limits]).as_ref(),
        Some(&both)
    );
}
