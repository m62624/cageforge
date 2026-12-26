# Specification 0011: Backend API Contract

Use `Backend::launch` to prepare and start one command. If you need to
inspect the prepared request, use the separate `PreparedExecution` operations on the
same backend instance. Retain the child until completion or confirmed
termination.

- Check all required capabilities before handing off a `PreparedBackendRequest`.
- Preserve typed native causes and report preparation warnings before spawn.
- A dynamic launch prepares and spawns on the same backend. Each child owns its native lifetime.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-backend-api/model.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/src/model.rs) | Capabilities, identity and requests |
| [`cageforge-backend-api/requirements.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/src/requirements.rs) | Capability derivation |
| [`cageforge-backend-api/execution.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/src/execution.rs) | Static and dynamic launch |
| [`cageforge-backend-api/shared.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/src/shared.rs) | Concurrent process control |
| [`cageforge-backend-api/streams.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/src/streams.rs) | Detached pipes |
| [`cageforge-backend-api/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/src/error.rs) | Preparation, launch and stream errors |

## Public contract

The crate exposes these types.

- `BackendCapability`: one typed capability that a native backend may support;
- `BackendCapabilities`: a deterministic set of supported capabilities;
- `BackendRequest`: the command and effective sandbox submitted for preflight;
- `PreparedBackendRequest<'_, B>`: an opaque, validated handoff produced only
  after preflight succeeds and type-bound to the `SandboxBackend` `B` whose
  capabilities were checked, with a runtime identity check for the exact
  backend instance;
- `BackendContractError`: common failures such as unsupported capabilities,
  invalid runtime context, or invalid environment preparation; and
- `SandboxBackend`: capability discovery and stable backend identity;
- `PreparedExecution` and `SandboxChild`: static execution and lifecycle contracts; and
- `Backend`: object-safe launch through the same native implementation.

`BackendRequest::prepare_for` performs preparation using the capabilities
advertised by the supplied `SandboxBackend` and a backend-supplied runtime
`PathResolutionContext`. The trait itself exposes only
capability discovery, so an implementation cannot override the common
preflight algorithm and validate against a broader, self-selected capability
set. Execution traits delegate native preparation, launch, and child lifecycle
to the backend. They introduce no process runtime, PTY, or native enforcement
implementation. The static API preserves the native child and error type;
dynamic launch owns that same child behind its shared lifecycle interface.

The prepared handoff is bound to the concrete backend type `B` at compile time
and stores a runtime `BackendIdentity` for the exact instance passed to
`prepare_for`. A native lowering method should accept
`PreparedBackendRequest<'_, Self>` and pass that same instance to every
accessor. This prevents a request preflighted against one backend instance
from being consumed by another instance of the same type with different
capabilities or enforcement state. The prepared handoff also stores the
capability snapshot and each accessor rejects a changed snapshot with a typed
`BackendCapabilitiesMismatch` error. The identity and snapshot checks are
caller-managed contract checks, not proof that operating-system enforcement
exists.

Capability values must use enums or named types rather than ambiguous boolean
parameters. The capability vocabulary must cover the portable inputs that can
change backend safety:

- filesystem access modes and protected paths;
- workspace, root, temporary, and minimal path scopes, with separate
  capabilities for absolute, workspace, system-root, minimal, temporary-
  directory, and slash-tmp selectors, including the runtime scope needed by
  workspace-relative selectors and deny globs;
- deny-glob support, including explicit and unbounded scan-depth semantics,
  and missing-path behavior;
- network domain rules, resolved-address authorization, local-address
  restrictions, OS-managed Windows named pipes, pathname Unix-socket isolation, and
  separate per-path allow/explicit-deny rules;
- external enforcement declarations;
- environment bases, filters, and overrides; and
- supported command stdio and timeout modes.

In particular, a restricted filesystem rule with a concrete scope requires
`FilesystemMissingPathBehavior`, and a locally enforced network policy with
`LocalNetworkAccess::Deny` requires `NetworkLocalAddressRestrictions` in
addition to exact resolved-target authorization.

The API must not claim a capability merely because a portable value can be
parsed. A native backend must report a capability only when it can enforce the
corresponding rule safely.

## Preflight behavior

Preparation is a synchronous, side-effect-free validation step. It receives
the backend's runtime `PathResolutionContext` and must:

1. verify that the effective policy and command can be represented by the
   backend's capabilities;
2. preserve the effective workspace-root restriction and use
   `EffectiveSandbox::path_context` with the backend's runtime context;
3. require a backend-selected `CoreEnvironment` before applying a core
   environment request;
4. reject unsupported filesystem rules with a typed error instead of silently
   dropping or widening them;
5. consume only the combined effective decisions, aggregate requirements, and
   complete immutable lowering views exposed by `EffectiveSandbox`; private
   requested/ceiling policies are never a backend choice. Every layer in a
   lowering view is mandatory input to native enforcement; and
6. keep network preparation on the resolved-target path. A hostname-only
   decision is never a connection authorization.

Preparation must always receive the runtime current directory and evaluate the
effective working directory against the effective filesystem policy. If the
command contains an explicit working directory, it is resolved against that
runtime directory when relative. If the command omits one, the runtime
directory is the directory the child would otherwise inherit. A missing
runtime current directory is a typed preparation error; a backend cannot
satisfy the `WorkingDirectory` capability by silently inheriting its own
process cwd. Denied directories fail preparation with a typed error.

The prepared request also exposes checked lowering helpers. Its
`PreparedBackendRequest::command_spec` contains only the executable and argv;
the checked cwd is available only from
`PreparedBackendRequest::working_directory`. This keeps a backend from
reconstructing an unchecked inherited or relative cwd from the original
command. The remaining launch values are exposed through typed accessors, and
the final environment is available only through
`PreparedBackendRequest::apply_environment`.
The other checked lowering helpers are:
`PreparedBackendRequest::path_context` returns the runtime context already
narrowed during `prepare_for`; `PreparedBackendRequest::working_directory`
returns the effective cwd resolved against that context; and
`PreparedBackendRequest::apply_environment` applies a backend-selected
`EnvironmentInput`. The prepared request also exposes effective filesystem
decision helpers using this bound context and the resolved network
authorization flow, so a backend does not need to manually combine requested
and ceiling policies. A symbolic filesystem selector with no paths in the
effective context is denied; it cannot be evaluated against a broader runtime
context. The context is also bound to this effective result, so contexts from
different requests are rejected. Their composition failures remain typed
backend contract errors.

`PreparedBackendRequest::filesystem_lowering` and
`PreparedBackendRequest::network_lowering` expose the complete immutable rule
inputs for native lowering. Filesystem layers include access rules, protected
relative paths, missing-path behavior, and glob settings. Network layers
include domain and Unix-socket rules, default modes, and local-address policy.
These views deliberately do not expose an independent requested or ceiling
policy; native code must apply every layer together.

The `CommandRequest::environment` value must equal the requested environment
used to create the `EffectiveSandbox`. Mixing a command with a composed result
from another environment specification is a typed contract error, not a
reason to choose one source implicitly.

`UnsupportedCapability` remains matchable by its `BackendCapability` value and
must render a human-readable description of the missing enforcement category;
diagnostics must not require callers to decode an opaque boolean or numeric
code.

`NetworkWindowsNamedPipeRules` requires strict endpoint isolation for a command
and its descendants. The native Windows backend advertises
`NetworkWindowsNamedPipeOsPolicy` for explicit delegation to Windows access
checks. Strict requests fail preparation. An explicit pipe list, including an empty
list, fails earlier during Windows profile resolution. A POSIX socket request on Windows also fails preparation. See the [Windows command policy](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md#windows-command-policy).

Preparation must not perform filesystem, DNS, or socket I/O. Native backends
perform those operations only after successful preparation and must follow
`specs/0012-native-backend-safety-contract.md`.

## Preparation warnings

A native backend may attach ordered `LaunchWarning` values to an accepted
prepared request. Each warning carries a stable code and a short message.
`Backend::launch_with_warnings` delivers each warning once, after preparation
succeeds and before spawn. A successfully launched dynamic child retains the same
warnings. An unenforceable request returns an error before spawn.
The CLI renders warnings through the selected diagnostic output. Python and
Kotlin expose them through `SandboxProcess.warnings` on ordinary and escalated
launches.

## Native backend responsibilities

The native backend remains responsible for:

- selecting and verifying its actual OS enforcement mechanism;
- resolving or constraining symlinks, junctions, reparse points, mounts, and
  drive boundaries;
- preventing validation/use races with descriptor- or handle-relative
  operations or an equivalent OS-native mechanism;
- resolving DNS once, checking every result, authorizing the exact
  `SocketAddr` immediately before connecting, and connecting only to that
  checked address;
- selecting the platform-specific core environment allowlist; and
- returning backend-specific errors for OS setup, spawn, and lifecycle
  failures.

`ExternalOwner` remains a caller-supplied identity token. The backend or
embedding application must separately establish that the external enforcement
boundary exists and is trusted.

`BackendIdentity` is created explicitly with `BackendIdentity::new()` and has
no `Default` implementation. Each constructor call creates a distinct backend
identity; cloning preserves identity and does not create a shared boundary.

## Process ownership

`PreparedExecution` and `SandboxChild` preserve native child and error types.
`Backend::launch` returns a type-erased child with the same destructor.
`SandboxExecutionError` retains the source error for each failed operation.

Use `SharedChild` to share a dynamic child. Poll and kill take exclusive
ownership for one operation. They release the slot mutex before calling the
backend. A guard returns the child and wakes a waiter on exit. A wait releases
the child between polls. Only a confirmed exit or successful kill is cached.
A failed operation can be retried. `ChildCompletion::Terminated` has no
numeric exit code.

`ChildStreams::take` transfers the available pipes out of the child. Each
operation owns one pipe during I/O. Concurrent use of the same pipe returns
`StreamUnavailable`. Closing a busy pipe prevents it from returning to
service. To interrupt a blocked peer, terminate the process boundary.
`SharedChild::streams` exposes the same stream API.

The upstream comparison for this change covers
`codex-rs/sandboxing/src/manager.rs::SandboxManager::{select_initial,transform}`
and `codex-rs/sandboxing/src/spawn.rs::spawn_process` in the checkout named by
UPSTREAM.md. Upstream selects a native launch path using its product request;
Cageforge retains composed policies and instance-bound preparation and exposes
library-owned execution traits instead of product request or PTY types.
This adapter does not change native enforcement, setup, or cleanup behavior.

## Native helper distribution

The host prepares resources through `HelperManager` before backend construction.
`NativeHelpers` carries the selected directory and immutable expected digests.
Neither type is part of a workload request or a policy capability.
See the [resource lifecycle](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).

## Session lifecycle

`Backend::session_backend` can return a private execution instance. Use the
original backend if it returns `None`. The typed implementation uses
`PreparedExecution::session_instance`. Keep preparation and launch on the
same instance. Release it after all session children have stopped.
