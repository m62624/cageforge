# cageforge-config

## Ownership

Parse trusted TOML and retain document origin, base and field context. Resolve
profile names, inheritance and platform overlays in `src/resolve.rs` and
`src/merge.rs`. Keep `src/schema.rs` aligned with the parser.

Keep the shared `CONFIG_TEMPLATES` documents in `templates/`. Every consumer
uses these bytes. Keep the catalog available without the `parser` feature.
Give each template a one-line summary in its first `# ` comment before the
first table. When adding a template, register it once in `CONFIG_TEMPLATES`,
then update policy tests, consumer checks, documentation and snapshots.

## Boundaries

Resolve relative paths without granting access. The CLI selects input flags. The
facade binds the resolved profile. Do not download helpers, install OS components or
enable the proxy runtime through this crate.

## Verification

Run `cargo test -p cageforge-config` and `python3 ci/cli/test_config_evidence.py`.
Cover missing profiles, cycles, overlay precedence, relative paths, error locations,
the schema and the examples.

Related specifications [0009](https://github.com/m62624/cageforge/blob/main/specs/0009-config-model.md) · [0026](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md).
