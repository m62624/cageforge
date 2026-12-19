# Specification 0018: Cageforge Facade Crate

Use `cageforge` to embed the native sandbox in Rust. Start with
`CommandRequest::from_argv` if the host supplies the command. Enable
`config` and use [profile resolution](#resolve-a-profile) to load TOML.
The [example](../crates/cageforge/examples/profile.rs) builds a request
without starting a child.

- Cargo selects one backend from the compilation target. There is no OS feature switch.
- `native_sandbox` uses host defaults. `native_sandbox_with` takes the native configuration.
- `packaged_sandbox` accepts an absolute resource directory and gateway configuration.
- Each launch creates a separate boundary. Sharing a backend shares no grants.

| File or module | Responsibility |
| --- | --- |
| [`cageforge/lib.rs`](../crates/cageforge/src/lib.rs) | Public exports |
| [`cageforge/profile.rs`](../crates/cageforge/src/profile.rs) | Profile context and ceiling |
| [`cageforge/preflight.rs`](../crates/cageforge/src/preflight.rs) | Approval and relaunch |
| [`cageforge/native.rs`](../crates/cageforge/src/native.rs) | Selection and packaged resources |
| [`cageforge/journal_launch.rs`](../crates/cageforge/src/journal_launch.rs) | Launch with diagnostics |
| [`cageforge/error.rs`](../crates/cageforge/src/error.rs) | Profile, preflight and initialization failures |

## Cargo features and dependency boundaries

The package exposes these features:

| Feature | Enables | Target |
| --- | --- | --- |
| `linux-bundled-bubblewrap` | `cageforge-linux` with its embedded Bubblewrap resource | Linux |
| `config` | `cageforge-config` and TOML profile re-exports | all targets |
| `network-runtime` | `cageforge-network-proxy` runtime | all targets |

The default feature set is empty. Portable model crates are always available;
the config crate is optional. Native dependencies are unconditional inside
target-specific dependency sections, so Cargo selects only the backend for the
compilation target. The facade must not compile a native backend module on a
different target, and CI checks each supported OS natively and with explicit
cross-target checks.

The facade must not depend on Bubblewrap source or compile third-party native
source. Linux's optional dependency consumes the staged resource according to
Specification 0015.

The package metadata for docs.rs must build the facade with all features for
the supported x86_64 and AArch64 Linux, Windows, and macOS targets. Each
target still receives only its matching native re-export through
target-specific dependencies and guards.

## Resolve a profile

With `config`, call `ProfileInputs::resolve` with a resolved profile, the
absolute host directory and an optional minimal root. Resolution includes
workspace roots, runtime aliases, executable roots and the selected environment.
An invalid path or composition returns `RuntimeInputError`. Capture the
context before consuming the inputs.

- `into_base` accepts disabled and on-demand approval. Preflight modes return
  `GrantRequired`.
- `preflight` binds the host identity and configured program to the original
  composition. Check any program override against the authorized request.
- Only on-demand modes permit an explicit [escalation](0025-dynamic-permission-escalation.md). A new grant
  authorizes a separate launch.

See the [profile example](../crates/cageforge/examples/profile.rs). For a
separate host ceiling use the [composition API](0010-policy-composition.md) directly.

## Execution

`DynSandbox::launch` combines backend-bound preparation and spawn. The
concrete `Sandbox` API exposes the two steps separately. A shared backend can
serve independent requests concurrently. Use [SharedChild](0011-backend-api-contract.md) when control
and pipe operations run on separate threads. The public API is synchronous.

The packaged constructor checks the resource directory before joining
`PackagedNativeResource` filenames. Windows provisioning remains explicit.
Missing helpers and unsupported platforms return typed errors. A facade call
never starts the command outside the selected sandbox.

The design follows the execution boundary in the frozen Codex review.
No product session, PTY or telemetry types cross the API.
