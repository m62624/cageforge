# Specification 0015: Bundled Bubblewrap Build and Resources

The published Linux CLI always includes the Bubblewrap fallback. The
facade includes it by default through `embedded-helpers`. Enable that
feature explicitly on `cageforge-linux` to include both the hardening
helper and Bubblewrap. With embedding disabled, `linux-bundled-bubblewrap`
on the facade or `bundled-bubblewrap` on the native crate supplies only
Bubblewrap. The fallback and helper manager share one copy of the target
executable. Packagers use `cageforge-bwrap` to build and verify it.

- Only `build-from-source` builds third-party C code. It also selects the digest builder.
- `embedded` selects an architecture-specific executable and digest.
- Reject a missing or invalid resource. The backend never downloads or builds a replacement.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-bwrap/build.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-bwrap/build.rs) | Source build |
| [`cageforge-bwrap/main.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-bwrap/src/main.rs) | Output staging |
| [`cageforge-bwrap/lib.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-bwrap/src/lib.rs) | Embedded bytes |
| [`cageforge-linux/bwrap.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/src/bwrap.rs) | Native verification |

## Source and licensing

The source is taken directly from the official Bubblewrap project at:

- tag: [v0.13.1](https://github.com/containers/bubblewrap/releases/tag/v0.13.1);
- commit: [`362936aea0d5c6e70f7af75d2d44b5a914cb4ba2`](https://github.com/containers/bubblewrap/commit/362936aea0d5c6e70f7af75d2d44b5a914cb4ba2);
- license: LGPL-2.1-or-later.

The source files, copyright headers, `COPYING`, `LICENSE`, `COPYING.LIB`, README, and
provenance record remain together under
`crates/cageforge-bwrap/vendor/bubblewrap/`. The Cageforge build wrapper is
Apache-2.0, while the bundled Bubblewrap component keeps its own license.

The source snapshot includes Bubblewrap's `safe_openat.c` and
`chroot_realpath.c` helpers. The build must compile these files together with
the existing Bubblewrap sources; omitting either helper is an incomplete and
unsafe update.

## Build contract

The `build-from-source` feature is the explicit source-builder mode. On Linux,
the crate invokes the target C compiler directly against the upstream
Bubblewrap sources and links the discovered `libcap` dependency from
`pkg-config`. It does not download source code during a normal build. The
`CAGEFORGE_BWRAP_SOURCE_DIR` variable can select another source checkout only
when the caller deliberately supplies one.

The dependency-facing `embedded` feature does not invoke that builder. It
selects one release-generated executable using `cfg(target_arch)`:

- `x86_64` uses `assets/linux-x86_64/bwrap`;
- `aarch64` uses `assets/linux-aarch64/bwrap`.

Each asset has a sibling `bwrap.sha256` manifest. It contains exactly 64
lowercase ASCII hex bytes with no spaces or line ending. The helper archive,
JAR and Python wheels must preserve these bytes.

The assets are produced by
the source-builder mode on matching native Linux runners, checked for the
expected ELF architecture and digest, and included in the published package.
The Linux backend enables this mode through its single public
`bundled-bubblewrap` feature with the dependency's default builder features
disabled.

The crate's staging command is:

```text
cargo run -p cageforge-bwrap -- --output <resource-dir>/bwrap
```

It creates an executable `bwrap` and a sibling `bwrap.sha256` manifest. The
resource must be built separately for every Linux target architecture. A
downstream application using the embedded feature does not run this command.

The bundled build uses the upstream default for `assume_kernel`. It uses
`mount_setattr` when supported and includes the upstream fallback for older
kernels. Building the binary requires Linux headers that define
`__NR_pivot_root`. Applications using an embedded binary do not compile it.

## Runtime selection

By default, `cageforge-linux` selects a compatible system `bwrap` from
`PATH`, excluding the current working directory. If it is missing or fails
the flag or help compatibility check, the backend tries the bundled resource.
Namespace and required proc-mount probe failures stop initialization.

Like the upstream launcher, Cageforge retains the result of selection.
`LinuxBackend::bubblewrap_origin()` and `bubblewrap_path()` describe the
executable pinned by this backend instance. The origin distinguishes a
`PATH` lookup, a verified bundled resource and an explicit executable even
if they resolve to the same file. On fallback,
`rejected_system_bubblewrap_path()` identifies a candidate that failed
the compatibility probe, if any. Diagnostics never repeat discovery.

Like the upstream Codex launcher, Cageforge checks a system candidate's
help before choosing a bundled fallback. Cageforge requires a successful
exit before interpreting advertised options. On failure, compare mandatory
`GLIBC_*` versions required from `libc.so.6` in the open ELF file with the
GNU C Library release of the host process. This inspection is diagnostic
only and cannot authorize execution. If the executable is too large for
inspection, metadata is unavailable or no mismatch is established, retain
the failed probe status. Never infer a library version from stderr.

The diagnostic identifies a system, bundled or explicitly selected
executable. `linux_bubblewrap_glibc_incompatible` reports both versions.
`linux_bubblewrap_help_failed` reports the unsuccessful status.
`linux_bubblewrap_incompatible` identifies missing options after success.

The bundled path comes from the configured resource directory or the sibling
`cageforge-resources` directory. When no resource directory is available and
`bundled-bubblewrap` is enabled, the backend materializes the embedded bytes
in a private directory. It verifies the executable and SHA-256 manifest
and probes the selected binary before accepting it.

In legacy packaging mode the hardening helper uses the application sibling first and the same resource
directory second. An application may select an explicit resource directory or
explicit executable paths.

## Security invariants

- A bundled executable without a valid digest manifest is rejected.
- A digest mismatch is rejected before Bubblewrap is executed.
- The validated binary is opened and pinned before backend construction
  completes; later spawns execute that descriptor rather than reopening the
  resource path.
- A system executable is never accepted merely because it exists; its help
  flags and namespace behavior are probed.
- Bubblewrap setup resolves source and destination paths inside the selected
  root using `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)` when available,
  with the upstream fallback for older kernels. Mount destinations are opened
  with no-follow semantics and mount setup rejects symlink targets.
- Cageforge never passes Bubblewrap's `--not-a-security-boundary` option; all
  setup failures remain fatal because the sandbox is an enforcement boundary.
- The resource fallback cannot widen a policy: it only supplies the native
  process boundary used by the already-composed Cageforge request.
- Embedding removes the build-time C compiler and target `libcap` sysroot
  requirement, but does not remove Bubblewrap's Linux runtime dependencies or
  kernel prerequisites. Those remain checked by the backend's typed probes.

## Native CI and packaging

The resource build is a matrix over native `x86_64` and `aarch64` Linux
runners. The jobs run when `cageforge-bwrap`, `cageforge-linux`, or one of the
actual shared dependencies of the Linux backend changes, and always on
`main`. Each job builds the pinned source, validates the output architecture,
stages its digest, runs the embedded-resource check, and uploads the
architecture-labelled resource artifact. The release packaging step must
include both assets and their manifests before a crate containing the
`bundled-bubblewrap` feature is published.

## Native helper distribution

Keep one copy of each pinned Bubblewrap asset in `cageforge-bwrap`.
The Linux crate declares both files in the official set. Check the digest
file as written at discovery and again against the open executable. Reject
whitespace, uppercase hex and any extra bytes. Probe a managed
fallback only after authenticating the sealed executable. Preserve the
system-first policy and explicit Bubblewrap selection.
See the [resource lifecycle](0027-native-helper-distribution.md).
