# Specification 0003: Policy and Command API

When adding a public constructor, check the same invariants through the
builder, deserializer and language bindings. Each route must produce a
request that the [host can compose](0010-policy-composition.md) and the
[backend can prepare](0011-backend-api-contract.md) without guessing which
checks the caller performed.

- Validate every construction path before returning a value.
- Keep fields private when direct mutation can bypass validation.
- Expose the complete decision when external ownership or malformed input can change the result.
- Use the same identity for matching, equality and hashing.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-command/command.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-command/src/command.rs) | Argument validation |
| [`cageforge-policy/policy.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy/src/policy.rs) | Policy construction |
| [`cageforge-policy-compose/compose.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy-compose/src/compose.rs) | Host limits |
| [`cageforge-backend-api/execution.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/src/execution.rs) | Process ownership |

## Ownership and identity

A command owns native program, argument and environment values. Borrow these
values for inspection. Move them at the backend handoff. The [command
contract](0008-command-model.md) defines how environment filters and overrides interact.

Use [native lexical keys](0005-shared-path-and-network-target-semantics.md) for path maps. Keep the spelling of a declaration
when it is part of a public snapshot. Preserve declaration order when it
affects a policy. Use explicit narrowing operations for permissions.
Sorting a diagnostic label cannot establish enforcement precedence.

`ExternalOwner` and `BackendIdentity` require explicit creation. A fresh
identity cannot stand in for an existing authority. Consume each exact
address authorization once. Do not give it `Clone` or `Copy`. Prepared
requests belong to the backend instance that checked them.

## Contract owners

The host decides what to grant. The backend checks that decision again
when it opens an object, starts a process or connects a socket. Interfaces
explain the result in the caller's language.

| Question | Owner |
| --- | --- |
| What did the caller ask for? | [Configuration](0009-config-model.md) resolves profiles and tracks locations. [Commands](0008-command-model.md) validate inputs. [Policy](0006-policy-model.md) defines access rules. |
| What can the host grant? | [Composition](0010-policy-composition.md) applies every ceiling. The [facade](0018-cageforge-facade.md) checks the [approval](0025-dynamic-permission-escalation.md), its scope and the session state. |
| Can the selected system enforce it? | The [backend contract](0011-backend-api-contract.md) carries typed decisions. Each [native backend](0012-native-backend-safety-contract.md) checks the effective request, including limits. [Windows](0016-windows-backend-implementation.md) owns ACL and MXC compatibility. |
| What needs checking again? | Native code verifies the object and launch context at use. The [proxy](0013-network-proxy.md) verifies the address before connecting. Each backend names its [helpers](0027-native-helper-distribution.md), and the shared verifier checks the selected files. |
| What does the caller see? | Preserve the [typed diagnostic](0026-structured-configuration-diagnostics.md). The [CLI](0019-cageforge-cli.md) owns flags and suggested commands. [Python](0021-cageforge-python-binding.md) and the [JVM](0020-cageforge-java-binding.md) share the Rust adapter and expose native language types. |

See [CI boundary checks](https://github.com/m62624/cageforge/blob/main/ci/README.md#check-crate-boundaries)
for dependency rules, target checks and local tests.

Public accessors can have downstream callers outside this workspace.
When changing a constructor, review every builder, adapter and deserialization
path that can produce the same value.

## Error paths

Import public errors from the owning crate root. Each crate that defines
public errors groups them in a private `error` module. A large module can
separate domains such as network, setup or transport. Keep a private
operation failure next to the code that interprets it. Preserve the
typed source when adding context. The [reporting contract](0026-structured-configuration-diagnostics.md)
defines which information may cross an adapter boundary.

## Design provenance

The comparison uses the Codex commit recorded in `upstream-review.toml`. The
relevant Codex areas are:

- `codex-rs/protocol/src/permissions.rs`;
- `codex-rs/protocol/src/models.rs`;
- `codex-rs/protocol/src/protocol.rs`;
- `codex-rs/app-server-protocol/src/protocol/v2/command_exec.rs`;
- `codex-rs/app-server-protocol/src/protocol/v2/process.rs`;
- `codex-rs/sandboxing/src/spawn.rs`;
- `codex-rs/core/src/sandboxing/mod.rs`;
- `codex-rs/core/src/spawn.rs`;
- `codex-rs/core/src/exec.rs`;
- `codex-rs/core/src/exec_env.rs`;
- `codex-rs/protocol/src/config_types.rs`;
- `codex-rs/protocol/src/shell_environment.rs`.
- `codex-rs/network-proxy/src/policy.rs` for host normalization behavior.

The policy and command crates contain no copied or source-derived Codex
implementation. Review upstream changes against the pinned commit in
`upstream-review.toml` before adapting a behavior.
