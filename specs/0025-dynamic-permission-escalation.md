# Specification 0025: Dynamic Permission Escalation

Use on-demand approval in a trusted host when an operation needs
additional access. Review the specific capability change before starting
a replacement command. A grant cannot modify a running process.
The [CLI](0019-cageforge-cli.md#approval) supports initial preflight only.

- Require an on-demand mode, a reason and at least one new capability.
- Bind approval to the expanded request and preserve the original capabilities.
- Start each approved expansion in an independent OneShot. Reject failed authorization.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-permissions/lib.rs`](../crates/cageforge-permissions/src/lib.rs) | Escalation request and grant |
| [`cageforge/preflight.rs`](../crates/cageforge/src/preflight.rs) | Composition and authorization |
| [`cageforge-python/grants.rs`](../crates/bindings/cageforge-python/src/grants.rs) | Python requests |
| [`cageforge-java/grants.rs`](../crates/bindings/cageforge-java/src/grants.rs) | JVM requests |

## Security contract

- A `PermissionEscalationRequest` names the immutable base request, the new
  capabilities, and a human-readable reason.
- The additional capabilities are merged with the base request to produce a
  new exact `PermissionRequest` and therefore a new grant identity.
- A trusted host approves all or a subset of the additional capabilities. The
  existing base capabilities remain in the relaunch grant.
- Keep the current session and its privileges unchanged. Verify the base
  request, selected program, additional permissions, ceiling and grant again.
  Give the approved command its own native boundary and lifetime.
- The relaunch receives a newly composed immutable policy and a newly
  authorized grant. A failed approval or preflight never starts the child.
- The effective policy remains bounded by the configured environment and
  workspace ceiling; dynamic filesystem and network additions are explicit
  and validated before composition.
- Dynamic escalation is available only for `on-demand` and
  `preflight-and-on-demand` approval modes. `disabled` and `preflight` do not
  enable it.

## Capability scope

Cageforge supports explicit filesystem read/write and
map-executable roots, plus explicit domain and local-IPC endpoints. It rejects
unrestricted sentinels, deny-only additions, malformed paths, and child
process changes that cannot be represented by the relaunch policy. The
rejected request is reported through a typed error.

Dynamic requests do not contain credentials, bearer tokens, or authentication
material. A reason is diagnostic metadata and must not be used as an
authorization decision.

## Binding contract

The host reviews the complete request and approves a grant.
Start a separate command for the approved expansion. When replacing
an existing process, stop that process first. Other commands continue.

| Host | Request access | Approve | Start the replacement |
| --- | --- | --- | --- |
| Rust | `PreflightPlan::request_escalation` | `GrantAuthority::approve_escalation` | `LaunchPlan::into_escalated`, then `launch` |
| Python | `request_escalation` | `approve_escalation` | `one_shot().launch_escalated` |
| Java or Kotlin | `requestEscalation` | `approveEscalation` | `oneShot().launchEscalated` |

Bindings map expected failures to stable typed error categories and keep the
native process lifecycle owned by Rust. The foreign-language objects are
handles to the same request, grant, and relaunch model; they do not implement
a second permission engine. Blocking native work is performed outside
language-runtime synchronization, and Rust panics never cross an FFI boundary.
