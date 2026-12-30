# cageforge-upstream-review

## Ownership

Read the root instructions and Specification 0004. Keep the local review commands in
`src/main.rs`. This private tool compares configured scopes against the pinned baseline.

- Read configuration from `upstream-review.toml`. Compare the frozen revision only
  within configured scopes and their documented Rust module directories.
- Keep `check` usable without an external checkout. Resolve the checkout for `status`
  and `diff` from the documented option, environment or configuration.

## Boundaries

The review tool has its own command parser. It has no role in sandbox execution.

- Use direct Git arguments through `Command`. Never invoke a shell, fetch sources, copy
  upstream code or update `last_adapted_commit` automatically.
- Keep both repositories unchanged. The tool must not create branches, commits, pull
  requests or review bundles. It reports changes for a human to review.

## Verification

- Run `cargo run --locked --offline -p cageforge-upstream-review -- check` with no checkout.
- Keep output deterministic. Test missing inputs, invalid revisions, scope filtering and
  read-only behavior. Changes to the tool itself follow the repository workflow.

Related specifications [0004](https://github.com/m62624/cageforge/blob/main/specs/0004-upstream-review-tool.md).
