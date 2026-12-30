# cageforge-bwrap

## Ownership

Read the root instructions. Keep the native build in `build.rs` and expose the
verified target assets through `src/lib.rs`.

- Preserve the original sources, notices and license in `vendor/bubblewrap/`. Keep the
  vendor tree immutable during ordinary Rust changes. Review any upstream replacement
  separately against the official source.

## Boundaries

Leave launcher selection and enforcement to the Linux backend. Do not decide policy.

- Keep the Cageforge build integration separate from the LGPL component. Only this crate
  may compile the bundled C source. The Linux backend must not build or download that
  source.
- The crate's default `build-from-source` mode builds the original executable for native
  preparation. The dependency-facing `embedded` mode selects a reviewed asset and digest
  for the target architecture. It must not compile C or require a target sysroot.
- Keep default features off when Linux consumes the embedded resource. Check the
  `bundled-bubblewrap` and `embedded-helpers` feature paths. Never fetch or build the
  resource at runtime.

## Verification

- Exercise the source and embedded feature paths for x86_64 and ARM64. Compare
  each digest file as 64 lowercase ASCII hex bytes without a line ending. Check
  the complete license text and corresponding source in the distribution.
- Verify every published target, executable, manifest and license. Test absent, invalid
  and incompatible resources. A missing resource must never cause an unsandboxed launch.

Related specifications [0014](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md) · [0015](https://github.com/m62624/cageforge/blob/main/specs/0015-bundled-bubblewrap.md) · [0027](https://github.com/m62624/cageforge/blob/main/specs/0027-native-helper-distribution.md).
