# cageforge-permissions

## Ownership

Keep requests, reviews, trusted issuance, grant scope and consumption in
`src/lib.rs`. Manage persisted decisions in `src/store.rs` and verify owner storage
in `src/owner_directory`.

## Boundaries

Accept a decision through the host contract. Leave prompting, terminal output,
language conversion, backend choice and process launch to callers. Never treat a
record from an unverified directory as authority.

## Verification

Run `cargo test -p cageforge-permissions`. Check mismatched, stale and revoked
grants, reuse for each scope, concurrent consumption, and insecure ownership or
permissions on storage.

Related specifications [0022](https://github.com/m62624/cageforge/blob/main/specs/0022-permission-store-management.md) · [0025](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md).
