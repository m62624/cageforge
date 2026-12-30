# cageforge-policy

## Ownership

Define filesystem, network and local IPC rules. Keep pattern matching in
`src/filesystem.rs` and destination normalization in `src/network.rs`. Use the
shared path keys for comparisons.

## Boundaries

A Windows mode is a policy value. Only the Windows backend probes support. Leave
grants to the host, composition to the composer and CLI parsing to the CLI. Do not
probe the OS to decide a portable rule.

## Verification

Run `cargo test -p cageforge-policy`. Check nested allows and denials, globs,
workspace selectors, names, ports, address ranges and IPC. Compare equivalent
spellings and distinct identities.

Related specifications [0005](https://github.com/m62624/cageforge/blob/main/specs/0005-shared-path-and-network-target-semantics.md) · [0006](https://github.com/m62624/cageforge/blob/main/specs/0006-policy-model.md) · [0023](https://github.com/m62624/cageforge/blob/main/specs/0023-local-ipc-capability.md).
