> **Independent project:** Cageforge is not affiliated with, sponsored by, or endorsed by OpenAI.

# cageforge-bwrap

`cageforge-bwrap` builds the official upstream Bubblewrap executable used as
the bundled Linux resource for Cageforge and provides the reviewed
architecture-specific bytes to `cageforge-linux`. It keeps the Bubblewrap
implementation separate from Cageforge's Apache-2.0 Rust crates.

The source snapshot is Bubblewrap `0.13.1` at commit
`362936aea0d5c6e70f7af75d2d44b5a914cb4ba2`. Its original LGPL-2.1-or-later
notices are retained under `vendor/bubblewrap/`. The standalone license text
is also available at `licenses/bubblewrap-COPYING` in this crate.

The upstream release includes `--not-a-security-boundary` for callers that
only need filesystem layout changes. Cageforge does not pass that option:
Bubblewrap setup failures remain fatal because Cageforge uses it as a security
boundary.

The default `build-from-source` feature builds the executable and its digest.
On Linux install a C compiler, `pkg-config` and the `libcap` development files.
Set `CAGEFORGE_BWRAP_SOURCE_DIR` only for a different reviewed source checkout.
To use the staged resource alone, disable default features and enable `embedded`.

The `embedded` feature supplies the prebuilt target resource selected by
`target_arch`; it does not invoke a C compiler. The supported Linux resources
are built independently for `x86_64` and `aarch64`, then included in the
published package together with their SHA-256 manifests. `cageforge-linux`
materializes and validates the selected bytes privately before using them as a
fallback for a compatible system Bubblewrap executable.

The `cageforge-linux/bundled-bubblewrap` feature enables `embedded`, so an
application does not need a local C toolchain or a separate staging step for
the bundled mode. The embedded executable still has the host's normal Linux
runtime and kernel prerequisites; embedding only removes the build-time
Bubblewrap toolchain requirement.
