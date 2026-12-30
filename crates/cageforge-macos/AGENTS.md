# cageforge-macos

## Ownership

Lower read and executable mapping rules together in `src/seatbelt.rs`. Authenticate
the helper and track descendants through the launchd coalition. Declare macOS
resources in `src/helpers.rs` and classify failures in `src/diagnostic.rs`.

## Boundaries

Do not add a separate executable permission or widen a file grant to its parent.
Keep explicit denials effective. Let the facade manage sessions and the CLI define
its flags and advice.

## Verification

Run the native macOS suite. Launch a readable program and load a library. Check a
denied sibling, a denied subtree, a ceiling with a narrower request, system paths,
helper failures and confirmed termination of descendants.

Related specifications [0017](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md) · [0024](https://github.com/m62624/cageforge/blob/main/specs/0024-macos-program-loading.md) · [0027](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
