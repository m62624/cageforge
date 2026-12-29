> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-permissions

Review access requests and issue grants for [Cageforge](https://github.com/m62624/cageforge).
[Review a command in the CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#manage-approvals) with a [preflight profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-preflight.toml) first.

The [approval mode](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#approval-modes) determines whether
the host must review each command and whether it may grant additional rights.
For a one-time change or a session update, [request access in Rust](https://docs.rs/cageforge/latest/cageforge/#approve-a-permission-change).
An optional [owner ceiling](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#which-permissions-can-change) limits what the host can approve.

## Compare the requested and approved access

A user can approve the local part of a request and refuse the connection.
Check that the selected permissions fit the request.

```rust
use cageforge_permissions::{NetworkCapability, PermissionError, PermissionSet, ProcessCapability};

fn main() -> Result<(), PermissionError> {
    let local = PermissionSet::new().with_child_process(ProcessCapability::new("git")?);
    let requested = local.clone().with_network(NetworkCapability::new("github.com:443")?);
    assert!(local.is_subset_of(&requested));
    assert!(!requested.is_subset_of(&local));
    Ok(())
}
```

## Approve one launch

Only trusted host code can make the decision. A request by itself gives no access.
This example uses [sha2](https://crates.io/crates/sha2) to identify two fixed inputs.
In your application, calculate the digests from the actual manifest and configuration.

```rust
use cageforge_permissions::{
    GrantAuthority, NetworkCapability, PermissionRequest, PermissionScope, PermissionSet, PlatformId,
    ProcessCapability,
};
use sha2::{Digest, Sha256};

fn digest(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let local = PermissionSet::new().with_child_process(ProcessCapability::new("git")?);
    let requested = local.clone().with_network(NetworkCapability::new("github.com:443")?);
    let request = PermissionRequest::new(
        "repository-viewer", "1.0",
        digest(b"repository-viewer 1.0"),
        digest(b"remote = 'github.com:443'"),
        PlatformId::current()?, std::env::consts::ARCH, requested,
    )?;

    let selected = request.narrow(local)?;
    let grant = GrantAuthority::new().approve(selected, PermissionScope::Launch)?;
    assert!(grant.matches(&request));
    assert_eq!(grant.approved().child_processes(), request.capabilities().child_processes());
    assert!(grant.approved().network().is_empty());
    Ok(())
}
```

[`matches`](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#stable-identities)
checks which request the grant belongs to. Enforce `grant.approved()` at launch.
Here the tool can start Git but cannot connect to GitHub.

## Store and revoke grants

Keep the [grant store](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#using-grants-in-an-application) outside the workspace.
[Revoking a grant](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md#listing-and-revocation) affects future launches. It leaves running commands alone.
