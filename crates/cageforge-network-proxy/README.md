> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-network-proxy

Control outbound HTTP, HTTP CONNECT and SOCKS5 CONNECT traffic for [Cageforge](https://github.com/m62624/cageforge).
For a single command, [select a network profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/README.md) and let the backend start the proxy.

## Limit connection time

Set separate DNS and connection timeouts with `GatewayConfig` or a
[TOML profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-gateway.toml).
The connection attempts share one deadline across all resolved addresses.

```rust
use cageforge_network_proxy::{GatewayConfig, GatewayConfigError};
use std::time::Duration;

fn main() -> Result<(), GatewayConfigError> {
    let limits = GatewayConfig::new()
        .with_dns_timeout(Duration::from_secs(2))?
        .with_connect_timeout(Duration::from_secs(5))?;
    assert_eq!(limits.dns_timeout(), Duration::from_secs(2));
    assert_eq!(limits.connect_timeout(), Duration::from_secs(5));
    Ok(())
}
```

Use `GatewayConfig::with_relay_byte_limit` for one HTTP exchange or tunnel.
To share a [traffic and connection budget](https://github.com/m62624/cageforge/blob/main/specs/0013-network-proxy.md#session-limits)
across commands, set `NetworkLimits` on the network policy. Each session
counts bytes in both directions, including traffic before an approved change.

## Create a gateway for one destination

The default `runtime` feature includes the gateway. For configuration alone, disable default features.
This example also uses [cageforge-command](https://crates.io/crates/cageforge-command),
[cageforge-policy](https://crates.io/crates/cageforge-policy) and
[cageforge-policy-compose](https://crates.io/crates/cageforge-policy-compose).

```rust
use cageforge_command::EnvironmentSpec;
use cageforge_network_proxy::{GatewayConfig, NetworkGateway};
use cageforge_policy::{DomainAccess, DomainMode, FilesystemPolicy, NetworkPolicy, SandboxPolicy};
use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let network = NetworkPolicy::enabled()
        .with_domain_mode(DomainMode::Restricted)
        .with_domain("index.crates.io:443", DomainAccess::Allow)?;
    let policy = SandboxPolicy::new(FilesystemPolicy::restricted([]), network);
    let env = EnvironmentSpec::inherit_core();
    let host = PolicyCeiling::new(policy.clone(), env.clone());
    let effective = compose(CompositionRequest::new(&policy, &env, &host))?;
    let gateway = NetworkGateway::with_system_resolver(
        effective.network().clone(),
        GatewayConfig::new(),
    )?;
    let _bridge_key = gateway.ingress_key();
    Ok(())
}
```

Construction does not contact the registry. The trusted bridge calls
`authenticate` with the key before forwarding traffic to `serve_connection`.

## How the gateway checks a connection

The backend blocks direct connections and sends each request through an [authenticated stream](https://github.com/m62624/cageforge/blob/main/specs/0013-network-proxy.md#public-api-shape).
The gateway resolves the host once per outbound connection.
It checks the [exact IP address and port](https://github.com/m62624/cageforge/blob/main/specs/0013-network-proxy.md#exact-address-invariant) before it connects.
A [CIDR rule](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules) such as `192.168.0.0/24:443` lets you grant
a subnet without listing each IP. Allow names separately. If even one
DNS answer falls under a CIDR deny on the requested port, the gateway
rejects the request before it contacts any server.
