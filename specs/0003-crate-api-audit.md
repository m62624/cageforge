# Specification 0003: Policy and Command API

When adding a public constructor, check the same invariants through the
builder, deserializer and language bindings. Each route must produce a
request that the [host can compose](https://github.com/m62624/cageforge/blob/main/specs/0010-policy-composition.md) and the
[backend can prepare](https://github.com/m62624/cageforge/blob/main/specs/0011-backend-api-contract.md) without guessing which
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
contract](https://github.com/m62624/cageforge/blob/main/specs/0008-command-model.md) defines how environment filters and overrides interact.

Use [native lexical keys](https://github.com/m62624/cageforge/blob/main/specs/0005-shared-path-and-network-target-semantics.md) for path maps. Keep the spelling of a declaration
when it is part of a public snapshot. Preserve declaration order when it
affects a policy. Use explicit narrowing operations for permissions.
Sorting a diagnostic label cannot establish enforcement precedence.

`ExternalOwner` and `BackendIdentity` require explicit creation. A fresh
identity cannot stand in for an existing authority. Consume each exact
address authorization once. Do not give it `Clone` or `Copy`. Prepared
requests belong to the backend instance that checked them.

## Contract owners

- [Policy](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md) owns path patterns, normalized domains and access decisions.
- [Configuration](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md) resolves profiles and keeps source locations.
- [Composition](https://github.com/m62624/cageforge/blob/main/specs/0010-policy-composition.md) intersects filesystem, environment and network constraints.
- [Backend preparation](https://github.com/m62624/cageforge/blob/main/specs/0011-backend-api-contract.md) checks capabilities against both layers.
- [Native enforcement](https://github.com/m62624/cageforge/blob/main/specs/0012-native-backend-safety-contract.md) checks the actual filesystem object or socket address.

Public accessors can have downstream callers outside this workspace.
When changing a constructor, review every builder, adapter and deserialization
path that can produce the same value.

## Error paths

Import public errors from the owning crate root. Each crate that defines
public errors groups them in a private `error` module. A large module can
separate domains such as network, setup or transport. Keep a private
operation failure next to the code that interprets it. Preserve the
typed source when adding context. The [reporting contract](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md)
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

This is a behavioral and boundary specification. Neither current Cageforge
crate contains copied or source-derived Codex implementation. The commit is
frozen in `upstream-review.toml`; future upstream changes are review candidates
for these two crates and are not pulled or merged automatically.
