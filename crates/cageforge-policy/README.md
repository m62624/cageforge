> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-policy

Define which files and network destinations a [Cageforge](https://github.com/m62624/cageforge) command can use.
[Try the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#run-without-a-file) to run a command under a policy.

See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) for file permissions, private temp and network modes.

## Restrict a destination

Check a host name before you give a policy to the backend.
This example accepts the registry index and rejects other hosts.

```rust
use cageforge_policy::{DomainAccess, DomainMode, NetworkDecision, NetworkPolicy, PolicyError};

fn main() -> Result<(), PolicyError> {
    let network = NetworkPolicy::enabled()
        .with_domain_mode(DomainMode::Restricted)
        .with_domain("index.crates.io", DomainAccess::Allow)?;

    assert_eq!(network.decision_for_domain("index.crates.io")?, NetworkDecision::Allow);
    assert_eq!(network.decision_for_domain("example.org")?, NetworkDecision::Deny);
    Ok(())
}
```

The [domain rule](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#security-invariants) permits all ports on that host. Use `index.crates.io:443` to allow only port 443.
The name check cannot authorize a connection.
The [gateway](https://crates.io/crates/cageforge-network-proxy) also checks the resolved address and port.

## Limit writes to one directory

Give the command read access to the workspace. Permit changes only under `out`.
The example calculates the access for two paths without creating files.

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
    ]);

    assert_eq!(files.access_for_path(&root.join("job.log"), &paths)?, FilesystemDecision::Read);
    assert_eq!(files.access_for_path(&root.join("out/list"), &paths)?, FilesystemDecision::Write);
    Ok(())
}
```

## How it works

A matching [deny rule](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#security-invariants) takes priority.
Otherwise, the most specific matching path determines read or write access.
The [native backend](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md#native-enforcement-boundary) checks the filesystem when it applies the rules.

Use [cageforge-policy-compose](https://crates.io/crates/cageforge-policy-compose) to apply a host limit
before you send the policy to a backend.
