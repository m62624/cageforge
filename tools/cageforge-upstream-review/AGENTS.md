# Upstream review tool

Read the root instructions and Specification 0004. These rules describe the behavior of
the tool.

- Read configuration from `upstream-review.toml`. Compare the frozen revision only
  within configured scopes and their documented Rust module directories.
- Keep `check` usable without an external checkout. Resolve the checkout for `status`
  and `diff` from the documented option, environment or configuration.
- Use direct Git arguments through `Command`. Never invoke a shell, fetch sources, copy
  upstream code or update `last_adapted_commit` automatically.
- Keep both repositories unchanged. The tool must not create branches, commits, pull
  requests or review bundles. It reports changes for a human to review.
- Keep output deterministic. Test missing inputs, invalid revisions, scope filtering and
  read-only behavior. Changes to the tool itself follow the repository workflow.
