# Specification 0027: Native Helper Distribution

## Managing helpers

Run `cageforge-cli helpers` to see the directory and status for this version
and architecture. A normal launch reuses verified resources or extracts the
embedded files on first use. It never invokes Cargo or contacts a release server.

Use `helpers verify` to check an existing set. For a damaged managed cache,
check the reported location before running `helpers embedded --replace`.
Use `helpers remove --yes` to clear verified files for this version.

Use `helpers embedded --directory PATH` to prepare an absolute directory for
another application. Repeat `--directory PATH` when inspecting it. This does
not change where later commands look. Use `helpers download` for the matching
release or `helpers build --source PATH` for a trusted checkout. Keep a separate
trusted copy of the build manifest for future verification with
`--trusted-manifest PATH`.

## Host contract

The facade exposes `Cageforge::helpers()`. Each native crate exposes `helpers()`.
The manager selects one compilation target and the exact native crate version.
`embedded()`, `download()`, `build_from_source()` and `resolve()` return an immutable
`NativeHelpers`. Its accessors expose the directory, source, version, target,
file names and SHA-256 values. `verify()` rechecks the files. `status()` distinguishes
an absent installation from a verified one. Invalid installations return errors.
Inspection, verification and resolution are read-only, including on an empty host.

An explicit selection through `command.helpers(&set)`, `builder.helpers(&set)`
or native configuration takes precedence. Otherwise prefer the embedded set,
then a trusted prepared set at the default location. Backends with existing
application packaging modes may use those modes when no set was selected.
An invalid selection fails without fallback. Never discover helpers via the
working directory, a workload's PATH, or a TOML profile. The host gives the
sandbox no extra access to the resource directory.

## Locations

`directory(path)` selects the exact absolute directory. It affects only the
manager and sets obtained from it. No global registration or second copy is
made. Use different directories for independently built sets.

### Linux helper directory

The default is `$XDG_DATA_HOME/cageforge/helpers/VERSION/TARGET`. Without an
absolute XDG data directory, use `$HOME/.local/share/cageforge/helpers/VERSION/TARGET`.
Run `cageforge-cli helpers` for the exact path.

### macOS helper directory

The default is `$HOME/Library/Application Support/Cageforge/helpers/VERSION/TARGET`.
Run `cageforge-cli helpers` for the exact path.

### Windows helper directory

The default is `%LOCALAPPDATA%\Cageforge\helpers\VERSION\TARGET`.
Run `cageforge-cli helpers` for the exact path. The protected installation
is separate. Use `setup install --helpers-dir PATH` for a verified official
pair in another directory.

## Trust and recovery

Release manifests bind schema 1, version, target, ordered component names,
per-file SHA-256 and archive SHA-256. The manifest compiled into the native
crate remains available with embedding disabled. Authenticate the bounded
HTTPS response before parsing. Read only regular files with the exact expected
names and lengths within the limits. Verify each digest and executable format
for the host architecture. Never extract to archive-selected paths.

Only an explicit build may invoke unprivileged Cargo. Build the matching
version with the lockfile and only the platform helper binaries. A local
`source(path)` names the trusted workspace root. Include source contents,
lockfile, target, compiler and build options in cache identity. Keep the
trusted output hashes in the building process. For reuse by another process,
pin the result of `set.manifest()` in the application or a separately protected
file. The user must establish trust in that build. A cache record alone
cannot authenticate any executable, even if its hash matches.

Reject unsafe permissions, redirected paths, linked files and unsupported
filesystem checks. Serialize writers per directory. Validate and stage all
components before committing. A pending record blocks use of a partially
published set. Explicit replacement repairs a recognized set with the same
layout. A malformed record or unknown layout requires separate inspection.
Removal touches only verified managed components and metadata. Preserve other
files, the lock, other versions and unrelated directories.

## Native boundaries

Linux retains system Bubblewrap selection and checks managed executables on
sealed descriptors. macOS supplies a private copy of the authenticated helper
to launchd. Windows verifies both source executables before elevation and the
protected installed copies before use. Only explicit setup can change the
owner's Windows installation. Removing a cache must preserve an independently
trusted path to uninstall. MSI owns its application files separately.

See [Linux](0014-linux-backend-implementation.md),
[Bubblewrap](0015-bundled-bubblewrap.md),
[Windows](0016-windows-backend-implementation.md) and
[macOS](0017-macos-backend-implementation.md).

## Publication

Build x86_64 and aarch64 on Linux GNU, macOS and Windows MSVC from a single
revision. Stage one manifest per target and both architectures per native
crate. The compiled program includes only its target. Keep generated resources
out of Git. Build scripts only select staged inputs. Bootstrap binaries with
embedding disabled before building the application.

Publish `cageforge-helpers-TARGET.tar.xz` on Unix and
`cageforge-helpers-TARGET.zip` on Windows under the exact version tag.
The repository and version come from Cargo package metadata. The Linux
archive reuses the pinned Bubblewrap resource from `cageforge-bwrap`.

Validate all six archives, the Cargo packages, installed CLIs and a standalone
application built from an isolated registry before publication. The application
must work offline with no CLI, Cargo or checkout on its runtime search path.
On Windows it explicitly installs and removes the sandbox. Recheck the
packaged payloads before publishing with the trusted registry identity.
