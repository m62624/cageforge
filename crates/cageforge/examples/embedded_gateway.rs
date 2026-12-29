// SPDX-License-Identifier: Apache-2.0

//! Choose proxy timeouts for an embedded policy. Inspect the plan without
//! running a program or making a network connection.

use cageforge::{
    CompositionRequest, DomainAccess, DomainMode, EnvironmentSpec, FilesystemPolicy, GatewayConfig,
    NativeSandboxConfig, NetworkPolicy, NetworkRoute, PathResolutionContext, PolicyCeiling,
    Sandbox, SandboxPolicy,
};
use std::{error::Error, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let network = NetworkPolicy::enabled()
        .with_domain_mode(DomainMode::Restricted)
        .with_domain("docs.rs:443", DomainAccess::Allow)?;
    let policy = SandboxPolicy::new(FilesystemPolicy::restricted([]), network);
    let environment = EnvironmentSpec::empty();
    let owner = PolicyCeiling::new(policy.clone(), environment.clone());
    let context = PathResolutionContext::new().with_current_directory(std::env::current_dir()?)?;
    let input = CompositionRequest::new(&policy, &environment, &owner);

    let gateway = GatewayConfig::new()
        .with_dns_timeout(Duration::from_secs(3))?
        .with_connect_timeout(Duration::from_secs(5))?;
    let native = NativeSandboxConfig::new().with_network_gateway(gateway);
    assert_eq!(
        native.network_gateway_config().dns_timeout(),
        Duration::from_secs(3)
    );
    let sandbox = Sandbox::builder()
        .composition(input, &context)
        .build_with(native)?;

    let plan = sandbox.command("fetch").plan()?;
    assert_eq!(plan.network_route(), NetworkRoute::Proxy);
    assert_eq!(sandbox.gateway().dns_timeout(), Duration::from_secs(3));
    assert_eq!(plan.gateway(), sandbox.gateway());
    assert_eq!(plan.gateway().connect_timeout(), Duration::from_secs(5));
    Ok(())
}
