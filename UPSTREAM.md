# Upstream Provenance

## Source repository

- Repository: <https://github.com/openai/codex>
- Tracking mechanism: `upstream-review.toml` and an externally maintained
  Codex checkout; no automatic pull or fetch is performed
- Baseline commit: `8aedba0c4f5e0f52abb8e49388d9cc8b1f84ec1e`
- Baseline date: 2026-12-19
- Baseline state: frozen; future Codex updates require a deliberate manual review

The machine-readable tracking configuration is upstream-review.toml. It stores
only the upstream location, configured source scopes, and the last adapted
commit SHA. It does not store an upstream source snapshot in the Cageforge
repository. The external checkout is updated manually before review.

## Native sandbox review

The current baseline advances the native sandbox comparison from
`c6058ccaa91ab17159cf805bf4d6d4edd87fe5fc` (2026-08-17). Use that
earlier revision for historical comparisons of portable components outside
this review. The intervening macOS review at
`50d77959bf927293c4b5ddcca81d05331ae582ea` covered preference IPC, root
replacement and protected ancestor renames.

| Upstream behavior | Cageforge decision |
| --- | --- |
| Linux [x32 filtering](https://github.com/openai/codex/pull/61206) and [key requests](https://github.com/openai/codex/pull/61256) | Apply ABI-aware seccomp rules and restrict kernel key requests in Offline and Proxy. Retain Landlock for Unix socket policy. |
| Linux [nested mounts](https://github.com/openai/codex/pull/69252) and [file mask parents](https://github.com/openai/codex/pull/69068) | Anchor nested write paths and verify pinned identities before releasing the child. |
| macOS [descriptor controls](https://github.com/openai/codex/pull/46500) and [overlapping grants](https://github.com/openai/codex/pull/67096) | Restrict mutating file controls and exercise exclusions across explicit temporary and workspace roots. |
| Windows [directory enumeration](https://github.com/openai/codex/pull/68448) and [ACL updates](https://github.com/openai/codex/pull/68439) | Test explicit directory grants, policy isolation and verified handle updates under a concurrent reader. No implicit user profile grant. |

The comparison covers independently implemented behavior in the existing
native backends. The Windows sandbox service, transparent TCP routing
and TLS interception remain outside the adaptation.

## Tracked source areas

| Upstream path | Cageforge destination | Status |
| --- | --- | --- |
| `codex-rs/protocol/src/permissions.rs` | `crates/cageforge-policy` | Behavior-tracked; independently implemented |
| `codex-rs/protocol/src/models.rs` | `crates/cageforge-policy`, `crates/cageforge-command` | Behavior-tracked; independently implemented |
| `codex-rs/protocol/src/protocol.rs` | `crates/cageforge-policy` | Behavior-tracked; independently implemented |
| `codex-rs/sandboxing/src/policy_transforms.rs` | `crates/cageforge-policy` | Behavior-tracked; independently implemented |
| `codex-rs/network-proxy/src/policy.rs` | `crates/cageforge-policy` | Host and domain normalization behavior tracked; proxy enforcement excluded |
| `codex-rs/network-proxy/src/runtime.rs` | `crates/cageforge-policy`, future network backends | Resolved-address local-network protection generalized without importing proxy or DNS runtime code |
| `codex-rs/sandboxing/src/policy_transforms.rs` | `crates/cageforge-policy-compose` | Portable intersection behavior audited; independently implemented |
| `codex-rs/protocol/src/permissions.rs` | `crates/cageforge-policy-compose` | Decision and ownership concepts audited; independently implemented |
| `codex-rs/protocol/src/models.rs` | `crates/cageforge-policy-compose` | Portable policy request usage audited; product types excluded |
| `codex-rs/app-server-protocol/src/protocol/v2/command_exec.rs` | `crates/cageforge-command` | Behavior-tracked; independently implemented |
| `codex-rs/app-server-protocol/src/protocol/v2/process.rs` | `crates/cageforge-command` | Behavior-tracked; independently implemented |
| `codex-rs/protocol/src/config_types.rs` | `crates/cageforge-command` | Behavior-tracked; independently implemented |
| `codex-rs/sandboxing/src/spawn.rs` | `crates/cageforge-command` | Behavior-tracked; independently implemented |
| `codex-rs/core/src/sandboxing/mod.rs` | `crates/cageforge-command` | Execution-boundary inputs audited; independently implemented |
| `codex-rs/core/src/spawn.rs` | `crates/cageforge-command` | Execution-boundary inputs audited; independently implemented |
| `codex-rs/core/src/exec.rs` | `crates/cageforge-command` | Behavior-tracked; independently implemented |
| `codex-rs/protocol/src/shell_environment.rs` | `crates/cageforge-command` | Environment order and core-set behavior audited; Codex-only variables excluded |
| `codex-rs/core/src/exec_env.rs` | `crates/cageforge-command` | Runtime environment application audited; Codex session/profile injection excluded |
| `codex-rs/config/src/permissions_toml.rs` | `crates/cageforge-config` | Behavior-tracked; independently implemented |
| `codex-rs/config/src/schema.rs` | `crates/cageforge-config` | Upstream schema concepts are tracked while Cageforge keeps an independent schema |
| `codex-rs/protocol/src/config_types.rs` | `crates/cageforge-config` | Behavior-tracked; independently implemented |
| `codex-rs/core/src/config/permissions.rs` | `crates/cageforge-config` | Behavior-tracked; independently implemented |
| `codex-rs/core/src/config/resolved_permission_profile.rs` | `crates/cageforge-config` | Profile-root state audited; Codex profile types excluded |
| `codex-rs/core/src/exec_env.rs` | `crates/cageforge-config` | Behavior-tracked; independently implemented |
| `codex-rs/config/src/config_toml.rs` | `crates/cageforge-config` | Behavior-tracked; product wiring audited, Codex-only fields excluded |
| `codex-rs/config/src/merge.rs` | `crates/cageforge-config` | Profile inheritance merge behavior audited |
| `codex-rs/config/src/shell_environment_policy.rs` | `crates/cageforge-config` | Behavior-tracked; independently implemented |
| `codex-rs/protocol/src/shell_environment.rs` | `crates/cageforge-config`, `crates/cageforge-command` | Behavior-tracked; platform environment semantics audited |
| `codex-rs/core/src/config/mod.rs` | `crates/cageforge-config` | Behavior-tracked; profile selection audited, product trust excluded |
| `codex-rs/core/src/environment_selection.rs` | `crates/cageforge-config` | Behavior-tracked; runtime workspace-root consumption audited |
| `codex-rs/sandboxing/src/lib.rs` | `crates/cageforge-backend-api` | Backend boundary and capability families audited; implementation remains independent |
| `codex-rs/sandboxing/src/manager.rs` | `crates/cageforge-backend-api` | Sandbox preparation inputs and platform selection audited; Codex product types excluded |
| `codex-rs/sandboxing/src/spawn.rs` | `crates/cageforge-backend-api` | Spawn handoff responsibilities audited; process and PTY APIs remain outside the portable contract |
| `codex-rs/sandboxing/src/policy_transforms.rs` | `crates/cageforge-backend-api` | Effective-policy handoff audited; the Cageforge API accepts only `EffectiveSandbox` |
| `codex-rs/core/src/exec.rs` | `crates/cageforge-backend-api` | Execution boundary consumers audited; process lifecycle remains backend-owned |
| `codex-rs/exec-server/src/process_sandbox.rs` | `crates/cageforge-backend-api` | Prepared sandbox request flow audited; JSON-RPC and Codex protocol types excluded |
| `codex-rs/exec-server/src/local_process.rs` | `crates/cageforge-backend-api` | Local process lifecycle consumer audited; PTY, telemetry, and session state excluded |
| `codex-rs/sandboxing`, `codex-rs/linux-sandbox`, `codex-rs/bwrap` | Native Linux backend and future native backend review | Behavior-tracked; independently implemented where present |
| `codex-rs/windows-sandbox-rs` | `crates/cageforge-windows` | Elevated native behavior tracked for Specification 0016; independent implementation, not imported |
| `codex-rs/mxc-sandbox/src` | `crates/cageforge-windows` | SDK discovery and policy projection reviewed. Cageforge retains its authenticated Windows runner. |
| `codex-rs/network-proxy/src/windows_tcp_attribution.rs` | `crates/cageforge-windows` | Windows TCP owner and restricting-SID route behavior tracked; independent implementation, not imported |
| `codex-rs/network-proxy/src/windows_proxy_ingress.rs` | `crates/cageforge-windows` | Per-execution Windows proxy route isolation tracked; independent implementation, not imported |
| `codex-rs/sandboxing/src/seatbelt.rs` | `crates/cageforge-macos` | Seatbelt policy construction and per-command boundary behavior tracked for Specification 0017; independent implementation, not imported |
| `codex-rs/sandboxing/src/seatbelt_base_policy.sbpl` | `crates/cageforge-macos` | Closed-by-default macOS baseline behavior tracked; policy text is independently re-authored |
| `codex-rs/sandboxing/src/seatbelt_network_policy.sbpl` | `crates/cageforge-macos` | Required macOS network-service allowances tracked; policy text is independently re-authored |
| `codex-rs/sandboxing/src/seatbelt_read_only_platform_defaults.sbpl` | `crates/cageforge-macos` | Minimal platform visibility tracked; policy text is independently re-authored |
| `codex-rs/sandboxing/src/manager.rs`, `src/spawn.rs` | `crates/cageforge-macos` | Process handoff and lifecycle responsibilities tracked; Codex product and PTY protocols excluded |
| `codex-rs/vendor/bubblewrap` | `crates/cageforge-bwrap/vendor/bubblewrap` | Behavior comparison only; not the source of the bundled component |

## Bundled third-party source

The bundled Bubblewrap source is taken directly from the upstream project, not
from the Codex repository. The vendored build inputs match the tagged upstream sources byte for byte.

| Component | Repository | Tag | Commit | License |
| --- | --- | --- | --- | --- |
| Bubblewrap | <https://github.com/containers/bubblewrap> | [v0.13.1](https://github.com/containers/bubblewrap/releases/tag/v0.13.1) | [`362936aea0d5c6e70f7af75d2d44b5a914cb4ba2`](https://github.com/containers/bubblewrap/commit/362936aea0d5c6e70f7af75d2d44b5a914cb4ba2) | LGPL-2.1-or-later |

The current Cageforge crates are candidates for future upstream review, not
source imports. Their APIs and implementations were written independently in
Cageforge. The configured paths identify the Codex behavior that should be
rechecked when the frozen baseline is manually advanced. Native Linux and
Windows backend paths are tracked in their own scopes because their security
contracts are platform-specific; they are not portable source dependencies.

This mapping must be updated with the exact upstream commit, reviewed date,
and material changes whenever source-derived code is added or updated.
