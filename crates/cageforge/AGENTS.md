# cageforge

## Ownership

Expose public Rust imports and bind profiles in `src/profile.rs`. Own Session,
OneShot, Child, request, approval and application lifetimes. Pass the reviewed
command and typed reports across the native boundary.

Re-export `CONFIG_TEMPLATES` through `config-templates`. The `config`
feature adds profile parsing and implies `config-templates`.

## Boundaries

Use the composer for owner limits and the selected backend for compatibility and
error classification. Keep MXC rules and lists of OS errors out of the facade. Do
not depend on adapters, CLI presentation or wheel and JAR layouts.

## Verification

Run `cargo test -p cageforge` with and without `config`, and the native launch
suite. Exercise public imports, preflight, denials, session shutdown and error
causes. Check that `apply` preserves unrelated settings and helper selection and
affects only future commands.

Related specifications [0018](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md) · [0025](https://github.com/m62624/cageforge/blob/main/specs/0025-dynamic-permission-escalation.md) · [0026](https://github.com/m62624/cageforge/blob/main/specs/0026-structured-configuration-diagnostics.md) · [0027](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
