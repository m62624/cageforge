> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-backend-api

`cageforge-backend-api` is the contract layer between Cageforge's portable
execution values and a native Linux, macOS, or Windows backend. It defines the
typed handoff from a composed command and sandbox policy to the operating-
system integration that will enforce and launch them.

The crate turns a backend's declared enforcement capabilities into a common
preflight contract. `BackendRequest::prepare_for` accepts a request built from
`CommandRequest` and `EffectiveSandbox`, verifies every required capability,
and returns a prepared request or a typed error that identifies the failed
requirement.

## Choose the source of native files

Obtain a `HelperManager` from the facade or native crate. `resolve()` verifies
existing files without modifying them. `prepare()` can extract embedded
files. Only `download()` can fetch release files and only `build_from_source()`
invokes Cargo. Neither happens as a fallback after failed verification.

The resulting `NativeHelpers` describes the files verified at selection time.
Use `verify()` again before handing off paths. For a private build, retain
`manifest()` in a protected application resource. A new process needs those
pins to distinguish your binaries from modified cache files. An explicit
`replace()` permits repair of a known layout and still checks ownership and
links. See the [distribution contract](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).

## Share a dynamic child

Use `SharedChild::new` with the child returned by `DynSandbox::launch`.
Share it with `Arc`. `wait` lets another thread call `kill` between polls.
Both callers observe the first confirmed terminal result. A failed poll or
kill leaves the child available for a retry.

`streams()` exposes independent pipes. Use `write_stdin` for a single write
or `write_all_stdin` for the entire buffer. `close_stdin` sends EOF after
any active write. Drain stdout and stderr concurrently when both are piped.
Terminate the child to interrupt blocked peers.

## The handoff model

`Sandbox` and `SandboxChild` define shared preparation, launch, streams, and
child lifecycle operations. Each native crate implements these traits
directly; applications can use them through this crate or through the
`cageforge` crate. The concrete child and error types remain available.

`DynSandbox` supports a runtime-selected implementation behind
`Box<dyn DynSandbox>` or a shared `Arc<dyn DynSandbox>`. Its `launch` method
prepares and spawns on the same backend instance. It returns an owned child
with the common `SandboxChild` interface. `SandboxExecutionError` preserves
the failing operation and original native error; child destruction follows
the same native cleanup path as a concrete child.

```text
CommandRequest + EffectiveSandbox
                 │
                 ▼
        cageforge-backend-api
       capabilities + preflight
                 │
                 ▼
     native backend lowering/launch
```

`BackendRequest` accepts `CommandRequest` and `EffectiveSandbox`, so policy
composition and the `PolicyCeiling` intersection are completed before the
backend handoff. The command's `EnvironmentSpec` is checked against the
requested environment retained by the composed result, keeping command and
policy construction aligned.

Call `request.prepare_for(&backend, &base_context)` to run the common
capability and working-directory checks. `base_context` must include the
runtime current directory: it is checked even when the command does not set an
explicit cwd, so a child cannot silently inherit an unchecked directory from
the launching process. The backend trait only supplies its capabilities; it
cannot override this preflight with a broader set. The base context is
narrowed to the effective workspace ceiling, and an effective working
directory is rejected when the filesystem policy denies it. After preparation,
use `PreparedBackendRequest::command_spec` for the executable and argv values,
`PreparedBackendRequest::working_directory` for the resolved cwd,
`PreparedBackendRequest::path_context` to inspect the already narrowed
context, and `PreparedBackendRequest::apply_environment` with a
backend-selected `EnvironmentInput`. The filesystem decision helpers use that
same bound context and cannot be given a context from another request. A
symbolic selector is never evaluated without it. Use `filesystem_lowering` and
`network_lowering` to obtain every immutable constraint layer needed by native
lowering. Every returned layer is mandatory: the backend must enforce their
conjunction and must not lower only the requested or only the ceiling side.
Use `authorize_connection` to receive a decision that already combines the
requested and ceiling sides. Every prepared accessor takes `&backend` and
checks that it is the same instance used by `prepare_for`.

The returned `PreparedBackendRequest<'_, B>` is bound to the concrete backend
type `B` whose capabilities were checked. A native lowering method should
accept `PreparedBackendRequest<'_, Self>` so a handoff prepared for one backend
implementation cannot be passed to another backend implementation by accident.
It also carries a runtime `BackendIdentity`; every prepared accessor must be
called with the same backend instance that was passed to `prepare_for`, or it
returns `BackendContractError::BackendIdentityMismatch`. This prevents two
instances of one backend type with different enforcement state from sharing a
prepared handoff. The identity is a caller-managed token, not proof that
operating-system enforcement exists. Prepared accessors also compare the
capability snapshot captured during preflight and return
`BackendContractError::BackendCapabilitiesMismatch` if the backend changes
capabilities afterwards. The backend remains responsible for advertising only
capabilities it can actually enforce.

Capability names describe portable enforcement requirements, not a shared
operating-system mechanism. A Linux backend may advertise conventional
temporary-scope or pathname local-IPC enforcement while a Windows backend may
omit those capabilities and return the same typed unsupported-capability error
before lowering. Native path, object, and process mechanisms stay in each
backend.

Create `BackendIdentity` explicitly with `BackendIdentity::new()`. It has no
`Default` implementation because each new identity represents a distinct
backend boundary; cloning preserves an existing identity.

When a request needs an unsupported capability, preparation returns
`BackendContractError::UnsupportedCapability`. The error is matchable by its
`BackendCapability` variant and its display text names the required
enforcement, for example: `filesystem missing-path behavior (error or skip)`.

Capability checks include implicit requirements: a workspace-relative glob
needs `FilesystemScopes` so it is evaluated against the narrowed workspace
context, and every deny glob needs `FilesystemGlobScanDepth` because an absent
explicit depth means unbounded scanning. Concrete scopes also require the
matching selector capability: absolute, workspace, system-root, minimal,
temporary-directory, or the platform's conventional temporary scope. A
backend that cannot enforce any required behavior is rejected before lowering.

```rust
use cageforge_backend_api::{
    BackendCapabilities, BackendRequest, SandboxBackend,
};

struct ExampleBackend {
    capabilities: BackendCapabilities,
    identity: cageforge_backend_api::BackendIdentity,
}

impl ExampleBackend {
    fn new(capabilities: BackendCapabilities) -> Self {
        Self {
            capabilities,
            identity: cageforge_backend_api::BackendIdentity::new(),
        }
    }
}

impl SandboxBackend for ExampleBackend {
    fn identity(&self) -> &cageforge_backend_api::BackendIdentity {
        &self.identity
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.capabilities.clone()
    }
}

// A real backend constructs its capabilities from the enforcement mechanisms
// it can prove safe, then runs the common preflight before lowering the
// request to native process and filesystem APIs.
```

## Responsibilities

The crate owns:

- `BackendCapability` and `BackendCapabilities`;
- `BackendRequest` and the opaque `PreparedBackendRequest`;
- the synchronous `SandboxBackend` capability contract and common preflight;
- `Sandbox`, `DynSandbox`, and `SandboxChild` execution contracts;
- common unsupported-capability and preparation errors.

The native backend owns:

- enforcing the effective contract with native mechanisms such as Bubblewrap,
  Seatbelt, Windows access tokens and ACLs;
- symlink, junction, reparse-point, mount, and TOCTOU-safe enforcement;
- DNS resolution and exact `SocketAddr` connection authorization;
- platform-specific core environment selection; and
- process launch, stdio, timeout, cancellation, and lifecycle handling.

The native backend also owns classification of its typed launch errors. The
shared `BackendDiagnosticMetadata` and `BackendDiagnostic` contract is defined
here; each target backend supplies its own mapping, while the `cageforge`
facade only dispatches to the backend selected by `target_os`. This metadata
helps adapters present stable categories without replacing the original typed
error.

`cageforge` provides the ergonomic library API and target-specific backend
selection that connect this contract to a concrete execution flow.

## Structured diagnostics and lifecycle observations

A native backend can attach ordered `LaunchWarning { code, message }` values
to a successfully prepared request. `DynSandbox::launch_with_warnings`
delivers them before spawning the command. The returned child's `warnings()`
retains them for inspection. A policy the backend cannot enforce returns a
preparation error. Python and Kotlin expose the warnings as `process.warnings`.

`PathResolutionError`, command, policy and composition errors implement
`BackendDiagnostic` for portable input-validation reports.

`DiagnosticReport` distinguishes the primary error from its ordered `causes`
and its independent `related` failures. `with_cause` retains up to eight
classified causal summaries. `with_related` retains up to eight reports per
parent, preserving repeated codes and their individual details. Omitted direct
entries are counted in `causes_dropped` and `related_dropped`; the original
Rust error remains authoritative. `SandboxExecutionError::with_related`
retains independently returned typed errors without executing or retrying
operations; `related_errors()` exposes them even when a report is bounded. These values are presentation data, not
proof of authorization.

`DiagnosticTraceRecorder` is an optional caller-owned lifecycle recorder, also
available through the facade. `observe` invokes an operation once and returns
its original result. `DynSandbox::launch_with_trace` observes the combined
launch; the blanket implementation also distinguishes the public prepare and
spawn steps without repeating either operation. On failure a caller can attach the completed trace to a
report with `with_trace`; on success the caller can deliver it separately via
`write_json_line`. Handle sink failures separately from the operation result.
Attach a per-execution `TraceSink` with `DiagnosticTraceRecorder::with_sink`
to receive live events as native collectors or lifecycle steps produce them.
Implementations should enqueue promptly and track dropped observations so a
slow destination cannot delay a supervised thread. The terminal report retains
its independent limits.
The recorder retains at most 128 events and 32 KiB of serialized event data
(excluding the fixed envelope), with lower caller-selected limits and explicit
dropped counts. Execution IDs are process-local, not child PIDs. Each recorder
has its own sequence. Reported failure events include only the typed portable
category and stage, not arbitrary report text or error details. Workload
exit observations preserve unsigned 32-bit Windows status values. After a successful wait, call `child.collect_completed_trace(&mut recorder)`
before recording the exit status. The Windows backend looks for existing Security
4656 and 4663 records for the verified process. The report counts denied
file-handle requests and uses of the file-read or directory-list right
separately. A lookup error preserves observations already collected. On supervised GNU/Linux commands the helper can return file and socket observations in the same trace. Each event has a domain in `kind`. macOS can stream command-scoped Seatbelt file and network denials with a PID, native action and optional target.

For example, an unsupported portable capability can be rendered without
starting a process or requiring a TOML profile:

```rust
use cageforge_backend_api::{BackendCapability, BackendContractError, BackendDiagnostic};

let error = BackendContractError::UnsupportedCapability {
    capability: BackendCapability::StdioPipe,
};
let report = error.diagnostic_report();
assert_eq!(report.code, "backend_unsupported_capability");
println!("{}", report.render_human());
```

The [diagnostic code registry](diagnostic-codes.md) documents stable report
codes. The [capability matrix](capability-diagnostic-matrix.md) documents the
portable negotiation report contract.


Host-side process and standard-stream adapters can use `ProcessAccessError`
with `BackendDiagnostic::diagnostic_report()` for closed handles, unavailable
streams and typed I/O failures. This report does not infer native policy
failure from a host API misuse or an OS status; stream payloads are excluded.
