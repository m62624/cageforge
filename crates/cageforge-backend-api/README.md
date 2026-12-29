> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-backend-api

Check what a [Cageforge](https://github.com/m62624/cageforge) backend must support before it starts a process.
Use this crate to implement or inspect a backend. To run a command in an application,
start with the [Rust guide](https://docs.rs/cageforge/latest/cageforge/#run-a-command).

`SandboxBackend` reports identity and capabilities. Use `Backend::launch` to start a command.
`PreparedExecution` separates preparation from launch. `SandboxChild` controls the process.

See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) for file permissions, private temp and network modes.

## Inspect a capability

A backend reports its capabilities as a set.
A backend that can start a process can still lack support for a time limit.

```rust
use cageforge_backend_api::{BackendCapabilities, BackendCapability};

let features = BackendCapabilities::new().with(BackendCapability::CommandExecution);
assert!(features.supports(BackendCapability::CommandExecution));
assert!(!features.supports(BackendCapability::TimeoutLimit));
```

## Check the requirements of a command

Combine a [command](https://crates.io/crates/cageforge-command) with a
[policy](https://crates.io/crates/cageforge-policy) and a [host limit](https://crates.io/crates/cageforge-policy-compose).
The command must finish within five seconds and run offline. A backend
that advertises only `CommandExecution` cannot enforce those limits.

```rust
use cageforge_backend_api::{BackendCapability, BackendRequest};
use cageforge_command::{CommandRequest, EnvironmentSpec};
use cageforge_policy::SandboxPolicy;
use cageforge_policy_compose::{CompositionRequest, PolicyCeiling, compose};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let command = CommandRequest::from_argv(["git", "ls-files"])?
        .with_environment(EnvironmentSpec::inherit_core())
        .with_timeout(Duration::from_secs(5));
    let policy = SandboxPolicy::read_only();
    let host = PolicyCeiling::new(policy.clone(), EnvironmentSpec::inherit_core());
    let effective = compose(CompositionRequest::new(&policy, command.environment(), &host))?;
    let required = BackendRequest::new(&command, &effective).required_capabilities();

    assert!(required.supports(BackendCapability::TimeoutLimit));
    assert!(required.supports(BackendCapability::NetworkDisabled));
    Ok(())
}
```

## Prepare and launch a command

During [preparation](https://github.com/m62624/cageforge/blob/main/specs/0011-backend-api-contract.md#preflight-behavior), the backend checks paths and system controls without starting the program.
Use the same backend instance for `prepare` and `spawn`.

Keep the [child handle](https://github.com/m62624/cageforge/blob/main/specs/0011-backend-api-contract.md#process-ownership) until the process tree stops.
Use `SharedChild` if one thread must interrupt another thread's wait.
Return `ChildCompletion::Exited(status)` for a native result, including a Unix signal.
Use `ChildCompletion::Terminated` after a confirmed stop without a command status.
A wait timeout returns `None`. A command timeout returns an error.

For [tracing](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md#trace-contract), pass a `DiagnosticTraceRecorder` to `launch_with_trace`.
See the [Rust launch example](https://docs.rs/cageforge/latest/cageforge/#unified-execution-api).
