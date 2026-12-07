#[path="../../src/crates/cageforge-network-proxy/tests/support/mod.rs"]
mod support;
use cageforge_policy::{NetworkPolicy, DomainMode,DomainAccess,UnixSocketMode,WindowsNamedPipeMode};
#[test]
fn windows_fixture_requirements() {
    let ceiling=NetworkPolicy::unrestricted().with_windows_named_pipe_mode(WindowsNamedPipeMode::OsPolicy).unwrap();
    for (policy, expected_isolation) in [
        (NetworkPolicy::enabled().with_domain_mode(DomainMode::Restricted)
        .with_local_network_access(cageforge_policy::LocalNetworkAccess::Allow)
        .with_domain("allowed.test",DomainAccess::Allow).unwrap().with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy).unwrap(),true),
        (NetworkPolicy::enabled().with_domain_mode(DomainMode::Restricted)
        .with_unix_socket_mode(UnixSocketMode::Enabled)
        .with_local_network_access(cageforge_policy::LocalNetworkAccess::Allow)
        .with_domain("allowed.test",DomainAccess::Allow).unwrap().with_windows_named_pipe_mode(cageforge_policy::WindowsNamedPipeMode::OsPolicy).unwrap(),false),
    ] {
        let effective=support::effective_network(policy,ceiling.clone());
        let req=effective.requirements();
        assert_eq!(req.local_ipc_isolation(),expected_isolation);
        assert!(req.domain_rules());
        assert_eq!(effective.windows_named_pipe_mode(),WindowsNamedPipeMode::OsPolicy);
        println!("domain rules active, OsPolicy; local_ipc_isolation={}",req.local_ipc_isolation());
    }
}
