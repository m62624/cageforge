> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-policy-compose

Apply a host limit to a [Cageforge](https://github.com/m62624/cageforge) request.
A command can use only the access that every applicable policy permits.
To load a host limit from TOML, see the [owner limits guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#owner-limits).

## Keep a workspace read-only

The tool requests write access. The host allows only reads, so
[`compose`](https://github.com/m62624/cageforge/blob/main/specs/0010-policy-composition.md#composition-contract) keeps the workspace read-only.
Use [cageforge-command](https://crates.io/crates/cageforge-command) and
[cageforge-policy](https://crates.io/crates/cageforge-policy) for the inputs.

```rust
use cageforge_command::EnvironmentSpec;
use cageforge_policy::{FilesystemDecision, PathResolutionContext, PathSelector, SandboxPolicy};
use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::current_dir()?;
    let paths = PathResolutionContext::new().with_workspace_root(&root)?;
    let host = PolicyCeiling::new(SandboxPolicy::read_only(), EnvironmentSpec::inherit_core())
        .with_workspace_roots([root.clone()])?;
    let request = SandboxPolicy::workspace();
    let env = EnvironmentSpec::inherit_core();
    let effective = compose(
        CompositionRequest::new(&request, &env, &host).with_workspace_roots([root])?,
    )?;

    let context = effective.path_context(&paths)?;
    let access = effective.filesystem().access_for(&PathSelector::workspace_root(), &context)?;
    assert_eq!(access, FilesystemDecision::Read);
    Ok(())
}
```

Use `host.layers()` to inspect each owner's declaration and
`host.workspace_roots()` to see the allowed roots. The
[ceiling example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/permission_ceiling.rs)
combines separate file and network limits.

## Reject a workspace outside the limit

The host permits `project`. A tool that requests the sibling directory
`private` as its workspace gets a specific error before launch.

```rust
use cageforge_command::EnvironmentSpec;
use cageforge_policy::SandboxPolicy;
use cageforge_policy_compose::{CompositionError, CompositionRequest, PolicyCeiling, compose};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::current_dir()?;
    let env = EnvironmentSpec::inherit_core();
    let policy = SandboxPolicy::workspace();
    let host = PolicyCeiling::new(policy.clone(), env.clone())
        .with_workspace_roots([base.join("project")])?;
    let other = CompositionRequest::new(&policy, &env, &host)
        .with_workspace_roots([base.join("private")])?;
    assert!(matches!(compose(other), Err(CompositionError::WorkspaceRootNotGranted { .. })));
    Ok(())
}
```

## Combine independent limits

One owner allows only reads in the project. Another disables networking.
The path limit alone would still let the tool [request network access](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#offline-profiles-and-network-access).
If an owner allows `192.168.0.0/24:443`, a request for `192.168.0.16/28:443`
fits within that limit. Every other owner must also allow the
[whole range of addresses and ports](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md#requesting-a-network-range).
Check both decisions against a tool that requests full access.

```rust
use cageforge_command::EnvironmentSpec;
use cageforge_policy::{
    Access, FilesystemDecision, NetworkDecision, PathResolutionContext, SandboxPolicy,
};
use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let project = std::env::current_dir()?;
    let files = PolicyCeiling::builder().path(&project, Access::Read).build()?;
    let offline = PolicyCeiling::builder().offline().build()?;
    let host = files.intersect(&offline);
    let request = SandboxPolicy::full_access();
    let env = EnvironmentSpec::inherit_core();
    let effective = compose(CompositionRequest::new(&request, &env, &host))?;
    let context = effective.path_context(&PathResolutionContext::new())?;
    let access = effective.filesystem().access_for_path(&project, &context)?;
    assert_eq!(access, FilesystemDecision::Read);
    assert_eq!(effective.network().decision_for_domain("example.org")?, NetworkDecision::Deny);
    Ok(())
}
```

For [external enforcement](https://github.com/m62624/cageforge/blob/main/specs/0010-policy-composition.md#ownership-boundary), all policies must name the same owner.

Resolve built-in system sets with the host's trusted paths before launch.
Keep the `EffectiveSandbox` and its path context together when you [prepare a command](https://crates.io/crates/cageforge-backend-api).
