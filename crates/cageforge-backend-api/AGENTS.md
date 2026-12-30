# cageforge-backend-api

## Ownership

Check capability requirements and bind preparation to one backend. Keep the shared
child contract in `src/execution.rs`, reporting in `src/report.rs` and helper trust,
verification and storage in `src/helpers.rs`.

## Boundaries

Each backend declares its helper set and classifies its native failures. Do not
infer resource roles from Linux filenames, choose an engine, encode MXC rules or
suggest a CLI command. Keep file identity and digest checks at handoff.

## Verification

Run `cargo test -p cageforge-backend-api` and the prepared `helpers::` group in
common CI. Check unsupported capabilities, mismatched backend identity, termination
failures, invalid and replaced resources, recovery and nested causes.

Related specifications [0011](https://github.com/m62624/cageforge/blob/main/specs/0011-backend-api-contract.md) · [0012](https://github.com/m62624/cageforge/blob/main/specs/0012-native-backend-safety-contract.md) · [0026](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md) · [0027](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
