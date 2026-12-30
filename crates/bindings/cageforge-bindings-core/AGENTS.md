# cageforge-bindings-core

## Ownership

Share Rust adapter logic for profile and base selection in `src/profile.rs`, command
conversion in `src/command.rs` and managed lifetimes in `src/lib.rs`. Use public
facade operations for sandbox behavior.

## Boundaries

Keep this private Rust library free of JNI, PyO3, the CLI and direct native backend
dependencies. Do not publish it, build a separate dynamic library or duplicate the
policy engine. Language-specific conversion belongs in the two adapters.

## Verification

Run `cargo test -p cageforge-bindings-core`. Compare file and string profiles
against the same Rust, Python and JVM fixtures. Check close, cancellation, grant
ownership, invalid inputs and identical decisions for equivalent paths.

Related specifications [0018](https://github.com/m62624/cageforge/blob/main/specs/0018-cageforge-facade.md) · [0020](https://github.com/m62624/cageforge/blob/main/specs/0020-cageforge-java-binding.md) · [0021](https://github.com/m62624/cageforge/blob/main/specs/0021-cageforge-python-binding.md).
