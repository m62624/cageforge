# cageforge-path

## Ownership

Keep lexical normalization, comparison and containment in this crate. Use the keys
in `src/native.rs` for native path identity and `src/index.rs` for indexed lookups.

## Boundaries

Do not open objects, follow links or grant access here. Policy interprets a match.
The native backend must still verify the object before using it.

## Verification

Run `cargo test -p cageforge-path`. Cover parent components, component prefixes,
native spellings and aliases. Ensure equivalent keys agree in equality, hashing and
ordering. Verify that distinct names remain distinct.

Related specifications [0005](https://github.com/m62624/cageforge/blob/main/specs/0005-shared-path-and-network-target-semantics.md).
