# Specification 0007: Portable Sandbox Policy Boundary

Use this comparison when reviewing a change to the portable policy model.
For the rules an application can request, see the [policy model](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md).
For the guarantees a host must enforce, see the [native contract](https://github.com/m62624/cageforge/blob/main/specs/0012-native-backend-safety-contract.md).

- Retain access constraints across platforms.
- Keep product protocols, session state and telemetry outside the API.
- Verify each native guarantee on the corresponding OS.

| File or module | Responsibility |
| --- | --- |
| [`upstream-review.toml`](https://github.com/m62624/cageforge/blob/main/upstream-review.toml) | Review baseline |
| [`cageforge-policy/policy.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy/src/policy.rs) | Portable API |
| [`cageforge-policy-compose/lowering.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy-compose/src/lowering.rs) | Inputs to native code |

## Upstream reference

The policy boundary is compared with the Codex commit recorded in
`upstream-review.toml`. The relevant areas are:

- `codex-rs/protocol/src/permissions.rs`;
- `codex-rs/protocol/src/models.rs`;
- `codex-rs/sandboxing`;
- `codex-rs/linux-sandbox`;
- `codex-rs/windows-sandbox-rs`;
- `codex-rs/bwrap`.
- `codex-rs/network-proxy/src/policy.rs` for host and domain normalization;
- `codex-rs/network-proxy/src/runtime.rs` for resolved-address loopback,
  private-network, and DNS-rebinding protection.
- `codex-rs/network-proxy/src/connect_policy.rs` for checking the actual
  `SocketAddr` at the connection boundary.

This is a design boundary, not a source import. No Codex implementation code
is included in Cageforge by this specification.

## Required behavior

The policy and backend design must account for these upstream behaviors:

- filesystem access is recursive, any matching deny remains constraining, and
  the most-specific resolved read/write entry wins;
- a policy can distinguish managed enforcement, no outer sandbox, and an
  externally owned sandbox;
- filesystem entries can target absolute paths, workspace/project roots,
  system roots, platform runtime paths, the platform temporary directory, and
  `/tmp`;
- writable roots may carry read-only subpaths and protected metadata roots;
- deny-read entries may be exact subtree roots or validated `globset`-compatible
  glob patterns;
- glob expansion has an explicit maximum depth and malformed patterns must
  fail closed;
- missing filesystem entries can be skipped instead of materialized;
- network restriction is a separate capability from filesystem restriction;
  domain and Unix-socket defaults must be explicit rather than inferred;
  host matching must normalize case, trailing dots, ports, and bracketed IP
  literals before policy evaluation;
  resolved hostnames must not silently reach loopback or private addresses,
  and failed DNS resolution must fail closed;
  Linux additionally needs process and socket syscall restrictions, while
  macOS has explicit Unix-socket policy generation;
- Linux backend selection must account for system bubblewrap capabilities,
  bundled bubblewrap fallback, Landlock/seccomp behavior, and unsupported
  architectures;
- Windows enforcement has separate ACL, token, deny-read, firewall, and
  process-launch concerns and cannot be represented as a Unix-only path list.

The current `cageforge-policy` contract owns the portable parts of
these semantics: runtime path context, recursive constraining-deny filesystem
resolution, validated path globs, scan depth, missing-path behavior,
read-only carve-outs, mandatory `.git` metadata protection, additive custom
protected relative paths, explicit external-enforcement decisions, domain
defaults, host normalization, and Unix-socket defaults. `NetworkDecision`
preserves `Allow`, `Deny`, and `ExternallyEnforced` for domain and socket
queries; the Unix-socket boolean helper intentionally exposes only local
`Allow`.
`LocalNetworkAccess` and the resolved-address query provide the portable
decision boundary for loopback/private/DNS-rebinding protection without adding
DNS or proxy dependencies; a native backend supplies the resolver results and
must use `ResolvedNetworkTarget` and `authorize_connection` to bind them to the
actual connection.
The frozen Codex classifier covers common IPv4 special-purpose ranges and the
principal IPv6 local scopes, but omits several IPv6 ranges that its own
"non-public" contract intends to reject. Cageforge deliberately also rejects
non-global IPv4 destinations embedded in the NAT64 well-known prefix, the local
translation prefix, discard-only and dummy blocks, deprecated site-local
addresses, non-global IETF protocol assignments, benchmarking and
documentation blocks, 6to4, and SRv6 SID space, while preserving explicitly
globally reachable registry exceptions.
The frozen Codex IPv4 helper also classifies all of `192.0.0.0/24` as
non-public; Cageforge retains the globally reachable `192.0.0.9` and
`192.0.0.10` anycast exceptions while continuing to deny the rest of that
block. It also denies the deprecated `192.88.99.0/24` 6to4 relay block.
Portable glob rules are deny-only; a read/write glob is rejected as
unsupported rather than silently delegated. Filesystem and domain matching use
the same `globset`-compatible character classes, ranges, and negative classes
as the audited Codex matcher, while Cageforge keeps the matcher behind its own
portable API.
The remaining OS-specific behavior stays below the policy boundary. Codex's
product-specific `.agents` and `.codex` names are not copied into the public
API; callers can add generic protected relative paths when they need them.

These are design inputs for the current `cageforge-config`,
`cageforge-command`, `cageforge-policy-compose`, `cageforge-backend-api`, and
native backend crates. The portable command intent
boundary is now implemented in `cageforge-command`; it remains free of
operating-system and process-launch dependencies. None of these details
justify adding operating-system or process-launch dependencies to
`cageforge-policy`.

## Integration boundaries

Cageforge does not expose Codex's `PermissionProfile`, `SandboxPolicy`, or
legacy `sandbox_workspace_write`/`sandbox_mode` configuration names. The
canonical model is a generalized policy plus named user-defined profiles.

The old Codex workspace mode is not a compatibility alias and is not a second
policy system. Its useful semantics belong in a user-defined profile composed
from filesystem entries, network settings, and backend capabilities.
The profile resolver may provide an ergonomic Cageforge preset, but it must
resolve to the same canonical policy model and must not preserve Codex field
names or legacy serialization.

The requested profile and the effective backend policy are separate stages.
Profile inheritance may express an explicit requested override, but capability
intersection in `cageforge-policy-compose` is monotonic and may only narrow
filesystem, network, roots, and environment access. Mandatory `.git` protection
survives both stages.

The following Codex-specific concerns remain outside the policy crate:

- approval prompts and per-command permission escalation;
- network proxy routing and proxy attribution;
- PTY and stdio bridging;
- telemetry, rollout formats, and agent protocol types;
- Codex metadata names such as `.codex`.
