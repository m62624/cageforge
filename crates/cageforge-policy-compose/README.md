> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-policy-compose

Apply a host limit to a [Cageforge](https://github.com/m62624/cageforge) request.
A command can use only the access that every applicable policy permits.
To load a host limit from TOML, see the [owner limits guide](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#owner-limits).

## Keep a workspace read-only

The tool requests write access. The host allows reads.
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

## Reject a workspace outside the limit

Use the same root checks when a tool selects its own working directory.

```rust
use cageforge_command::EnvironmentSpec;
use cageforge_policy::SandboxPolicy;
use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::current_dir()?;
    let env = EnvironmentSpec::inherit_core();
    let policy = SandboxPolicy::workspace();
    let host = PolicyCeiling::new(policy.clone(), env.clone())
        .with_workspace_roots([base.join("project")])?;
    let other = CompositionRequest::new(&policy, &env, &host)
        .with_workspace_roots([base.join("private")])?;
    assert!(compose(other).is_err());
    Ok(())
}
```

## Combine independent limits

An omitted area leaves the request and other limits in force. A closed
list with no entries allows no project paths. Attach each limit before
preparing a command. Resolve built-in system sets through the trusted
runtime when a filesystem limit includes them.

```rust
use cageforge_policy::Access;
use cageforge_policy_compose::PolicyCeiling;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let project = std::env::current_dir()?;
    let files = PolicyCeiling::builder().path(&project, Access::Read).build()?;
    let offline = PolicyCeiling::builder().offline().build()?;
    let host = files.intersect(&offline);
    assert_eq!(host.sources().len(), 2);
    Ok(())
}
```

## How it works

[`compose`](https://github.com/m62624/cageforge/blob/main/specs/0010-policy-composition.md#composition-contract) checks the requested policy and the host limit separately.
If the command requests write access and the host allows only reads, the result is read-only.
For [external enforcement](https://github.com/m62624/cageforge/blob/main/specs/0010-policy-composition.md#ownership-boundary), all policies must name the same owner.

Pass the resulting `EffectiveSandbox` to [cageforge-backend-api](https://crates.io/crates/cageforge-backend-api).
Keep the path context with the result that created it.
