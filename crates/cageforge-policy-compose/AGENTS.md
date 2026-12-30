# cageforge-policy-compose

## Ownership

Intersect the request with each owner ceiling in `src/compose.rs`. Preserve the
complete filesystem layers, effective requirements and independent environment
limits in the views for native execution.

## Boundaries

Describe the requirements of the resulting policy. The backend selects its engine
and applies native restrictions. Leave approval to the host. Never mutate an ACL or
infer a grant from a path base.

## Verification

Run `cargo test -p cageforge-policy-compose`. Vary layer order, include a glob only
in a ceiling and check derived requirements. Changing a path must preserve the
requested environment, gateway settings and unrelated restrictions.

Related specifications [0010](https://github.com/m62624/cageforge/blob/main/specs/0010-policy-composition.md) · [0025](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md).
