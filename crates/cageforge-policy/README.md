> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-policy

Define which files and network destinations a [Cageforge](https://github.com/m62624/cageforge) command can use.
To set access rules for a program, use the [Rust facade](https://docs.rs/cageforge/latest/cageforge/#select-paths).

See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) for file permissions, private temp and network modes.

## Restrict a destination

Allow the registry index on port 443. Check the host and port together.

```rust
use cageforge_policy::{DomainAccess, DomainMode, NetworkDecision, NetworkPolicy, PolicyError};

fn main() -> Result<(), PolicyError> {
    let network = NetworkPolicy::enabled()
        .with_domain_mode(DomainMode::Restricted)
        .with_domain("index.crates.io:443", DomainAccess::Allow)?;

    assert_eq!(network.decision_for_domain("index.crates.io:443")?, NetworkDecision::Allow);
    assert_eq!(network.decision_for_domain("index.crates.io:80")?, NetworkDecision::Deny);
    assert_eq!(network.decision_for_domain("example.org:443")?, NetworkDecision::Deny);
    Ok(())
}
```

Omitting the port from an [allow rule](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#security-invariants) permits all ports on that host.
The name check cannot authorize a connection.
The [gateway](https://crates.io/crates/cageforge-network-proxy) also checks the resolved address and port.

## Exclude a host from a subnet

Use a [CIDR prefix](https://www.rfc-editor.org/rfc/rfc4632.html#section-3.1)
to allow port 443 on a private subnet. Deny one address with a `/32`.
These checks run locally without opening a connection.

```rust
use cageforge_policy::{DomainAccess, DomainMode, NetworkDecision, NetworkPolicy, PolicyError};

fn main() -> Result<(), PolicyError> {
    let network = NetworkPolicy::enabled()
        .with_domain_mode(DomainMode::Restricted)
        .with_domain("192.168.0.0/24:443", DomainAccess::Allow)?
        .with_domain("192.168.0.42/32:443", DomainAccess::Deny)?;
    assert_eq!(network.decision_for_domain("192.168.0.41:443")?, NetworkDecision::Allow);
    assert_eq!(network.decision_for_domain("192.168.0.42:443")?, NetworkDecision::Deny);
    Ok(())
}
```

See [CIDR network rules](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#cidr-network-rules)
for IPv6, port ranges and the rules for local addresses and DNS answers.

## Limit writes to one directory

Give the command read access to the workspace. Permit changes only under `out`.
Keep `out/private` closed. This check creates no files.

```rust
use cageforge_policy::{
    Access, FilesystemDecision, FilesystemPolicy, FilesystemRule,
    PathResolutionContext, PathSelector,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::current_dir()?;
    let paths = PathResolutionContext::new().with_workspace_root(&root)?;
    let files = FilesystemPolicy::restricted([
        FilesystemRule::new(PathSelector::workspace_root(), Access::Read),
        FilesystemRule::new(PathSelector::workspace("out")?, Access::ReadWrite),
        FilesystemRule::new(PathSelector::workspace("out/private")?, Access::Deny),
    ]);

    let access = |path: &str| files.access_for_path(&root.join(path), &paths);
    assert_eq!(access("job.log")?, FilesystemDecision::Read);
    assert_eq!(access("out/list")?, FilesystemDecision::Write);
    assert_eq!(access("out/private/key")?, FilesystemDecision::Deny);
    Ok(())
}
```

The more specific `out` rule permits writes to `out/list`. A matching
[deny rule](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#security-invariants) always takes priority.

Use [cageforge-policy-compose](https://crates.io/crates/cageforge-policy-compose) to apply a host limit
before you send the policy to a backend. See [which permissions can change](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change) during a session.
