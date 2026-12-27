# Bundled Bubblewrap

Read the root instructions and Specifications 0014 and 0015.

- Preserve the original sources, notices and license in `vendor/bubblewrap/`. Keep the
  vendor tree immutable during ordinary Rust changes. Review any upstream replacement
  separately against the official source.
- Keep the Cageforge build integration separate from the LGPL component. Only this crate
  may compile the bundled C source. The Linux backend must not build or download that
  source.
- The crate's default `build-from-source` mode builds the original executable for native
  preparation. The dependency-facing `embedded` mode selects a reviewed asset and digest
  for the target architecture. It must not compile C or require a target sysroot.
- Keep default features off when Linux consumes the embedded resource. Check the
  `bundled-bubblewrap` and `embedded-helpers` feature paths. Never fetch or build the
  resource at runtime.
- Verify every published target, executable, manifest and license. Test absent, invalid
  and incompatible resources. A missing resource must never cause an unsandboxed launch.
