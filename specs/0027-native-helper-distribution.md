# Specification 0027: Native Helper Distribution

Cageforge uses native programs called helpers to start or manage sandboxed processes.
Check the [directory for your OS](#locations) before you prepare or remove files.
For Rust applications, see [how to supply helpers](#supplying-helpers-from-rust).
On Windows, the [protected installation](0016-windows-backend-implementation.md#windows-setup-selection)
has a separate lifetime from the helper cache.

## Choosing helpers

| Source | What authorizes the files | How to select them |
| --- | --- | --- |
| Embedded or packaged release | SHA-256 values compiled into the consumer | Use the defaults. |
| Official files in a private directory | The same release hashes | Select the directory. |
| Your own binaries | A manifest you trust independently of the directory | Supply both the directory and the manifest. |
| Build from trusted source | Hashes recorded by the build | Keep the returned set. Save its manifest separately for the next process. |

All four paths check the version, target and selected files. An explicit
choice that fails verification stops the operation. A custom manifest changes
the expected hashes. It cannot disable file checks or change the target.

## Managing helpers

If you installed the CLI, start with `cageforge-cli helpers`. A missing cache
is normal on first use. The command prints the selected directory without
creating it. Use `cageforge-cli helpers verify` in a script that must fail
if any required file is absent or invalid. Neither operation downloads or
repairs files.

Use `doctor` to check the current version and target without preparing the
cache. It lists verified components and checks the protected installation
separately on Windows. Normal launches can unpack missing embedded resources.
A version or architecture mismatch requires the matching set in its own
directory. Keep user-selected directories and trusted manifests separate from
the default cache. Replacement always requires an explicit `--replace`.

For an offline machine, use `cageforge-cli helpers embedded`. It writes the
files shipped in the CLI and verifies them. Repeating it reuses a matching
set. Use `helpers download` when you want the official archive for this exact
version and architecture. A valid matching set satisfies that request even
offline. An empty cache requires HTTPS access to the release. Ordinary
launches never download files or run Cargo.

## Using a separate directory

Use `helpers embedded --directory PATH` to provision another application.
Give an absolute path in a private directory outside the workload. Check it
with `helpers verify --directory PATH`. This selection lasts for one command.
Later commands still use their default directory unless you repeat the flag.

If you already have the official helper archive, unpack its contents directly
into the selected directory. Keep the executable permissions and verify the
files there. A directory containing just the verified files can be used
without creating a cache record. You manage removal of that directory.

## Building trusted helpers

Use `helpers build` as a regular user to compile the matching native crate
from crates.io. To build a trusted checkout, pass `helpers build --source ROOT
--directory PATH`. ROOT contains the workspace `Cargo.toml` and `Cargo.lock`.
PATH is a separate output directory. Cargo may need the network for missing
dependencies. Only build sources whose build scripts you trust.

Local binaries may differ from the official release. Cageforge records the
SHA-256 of your build. Keep its `manifest.json` in a separately protected
location at build time. In a later process use
`helpers verify --directory PATH --trusted-manifest FILE`. Copying a manifest
from an untrusted directory after the fact cannot establish trust.

For a launch, pass `--helpers-dir PATH --trusted-manifest FILE` to `run`.
Repeat the options for `check` and `doctor` or when managing Windows setup.
They apply to that invocation only. Omit `--trusted-manifest` for the
official release files.

A repeat build can reuse verified files when the recorded inputs, target and
compiler match. Across CLI invocations pass the saved manifest again. After
changing the toolchain or checkout, choose a fresh directory or explicitly
replace a known installation. Save new trusted hashes after rebuilding.

## Repair and removal

If verification fails, first check the reported path and version. Stop
workloads using the files. To restore the CLI's own cached files, use
`helpers embedded --replace`. For an interrupted installation, repeat the
original preparation command with `--replace`. Replacement still rejects
unsafe links, incompatible layouts and unreadable records. For an unknown
directory, inspect it separately and prepare a fresh private directory.

Use `helpers remove --yes` to delete a verified managed set. Repeat
`--directory PATH` for a custom location and supply independent pins for a
local build. Removing an absent set succeeds. Other versions, unrelated
files and the coordination lock can remain. A later launch can recreate
missing embedded files. Removing the cache does not uninstall the CLI.

## Host contract

The facade exposes `Cageforge::helpers()`. Each native crate exposes `helpers()`.
The manager selects one compilation target and the exact native crate version.
`embedded()`, `download()`, `build_from_source()` and `resolve()` return an immutable
`NativeHelpers`. Its accessors expose the directory, source, version, target,
file names and SHA-256 values. `verify()` rechecks the files. `status()` distinguishes
an absent installation from a verified one. Invalid installations return errors.
Inspection, verification and resolution are read-only, including on an empty host.

Each native crate declares its resources with `HelperManager::for_platform`.
Each `HelperResource` binds the name, role and optional embedded bytes.
The declaration fixes the release order and the binaries built by Cargo.
An archive, manifest or local record cannot change those roles. The shared
manager checks the target, version, layout, hashes, permissions and native
executable formats. The receiving backend checks selections against its own
declaration and authenticates the files at handoff.

| Backend | Required release files in order | Explicit Cargo build |
| --- | --- | --- |
| Linux | `cageforge-linux-helper`, `bwrap`, `bwrap.sha256` | Build the first file. Include the supplied executable and digest together when embedded. |
| macOS | `cageforge-macos-helper` | Build the helper. |
| Windows | `cageforge-windows-setup.exe`, `cageforge-windows-command-runner.exe` | Build both executables. |

An official selection always requires the whole release set. A separately
pinned Linux build can contain just the hardening helper. The host still
needs a [compatible launcher](0015-bundled-bubblewrap.md#runtime-selection).
The data file `bwrap.sha256` contains the SHA-256 of `bwrap` as exactly 64
lowercase ASCII hex bytes. The data file's manifest entry hashes those 64 bytes.

An explicit selection through `command.helpers(&set)`, `builder.helpers(&set)`,
`ProfileFile::with_helpers` or native configuration takes precedence. Otherwise prefer the embedded set,
then a trusted prepared set at the default location. Backends with existing
application packaging modes may use those modes when no set was selected.
An invalid selection fails without fallback. Never discover helpers via the
working directory, a workload's PATH, or a TOML profile. The host gives the
sandbox no extra access to the resource directory.

### Supplying helpers from Rust

Start with `Cageforge::helpers()` in the facade or `helpers()` in a native crate.
To omit embedded executables from a facade application, set
`default-features = false`. Check `cargo tree -e features` if another
dependency enables embedding.

| Source | Call on the manager | Requirement |
| --- | --- | --- |
| Embedded files | `embedded()?` | `embedded-helpers` |
| Official archive | `download()?` | `download-helpers` |
| Unpacked official files | `directory(path).resolve()?` | Absolute private directory for this version and target |
| Published sources | `build_from_source()?` | Cargo and the target toolchain |
| Trusted checkout | `source(root).build_from_source()?` | Workspace root containing `Cargo.lock` |

Give the returned set to `Sandbox::builder().helpers(&set)` or to the
native backend configuration with `with_helpers(&set)?`. A custom directory
only affects calls that use the set. See the [directory example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/helpers.rs).

With the `config` feature, use
`Cageforge::from_file(path)?.with_helpers(&set).default_profile()?`.
Both `default_profile()` and `profile(name)` verify the selected files.
Changing permissions in a session keeps the host's helper selection.

For a local build, save `set.manifest()?` independently at build time.
On a later run use `directory(path).trusted_manifest(bytes).resolve()?`
with those trusted bytes. See [trust and recovery](#trust-and-recovery).

On Windows, select the pair with `WindowsSetupConfig::new().with_helpers(&set)?`
before installation. Keep the same trusted configuration for verification
and removal. Selecting a new source does not update the protected copies.
Stop active commands and run setup again to install a different pair.

## Locations

`directory(path)` selects the exact absolute directory. It affects only the
manager and sets obtained from it. No global registration or second copy is
made. Use different directories for independently built sets.

### Linux helper directory

The default is `$XDG_DATA_HOME/cageforge/helpers/VERSION/TARGET`. Without an
absolute XDG data directory, use `$HOME/.local/share/cageforge/helpers/VERSION/TARGET`.
Run `cageforge-cli helpers` as the account that will launch the workload.
A service account may have a different home from your interactive shell.

The Linux helper archive contains `cageforge-linux-helper`, `bwrap` and
`bwrap.sha256`. Keep all three files together. Run `doctor` to see which
`bwrap` the backend selected. It prefers a compatible system copy. If that
copy fails the compatibility check, the report shows its path.
`SHA-256 verified` means the file passed the integrity check. Only the
selected copy runs the namespace tests.

Verification checks the files. Use `doctor` on the destination host to test
the launcher with its system libraries and kernel. If Bubblewrap needs a
newer glibc, the report identifies the selected launcher and shows both
versions. Install a compatible Bubblewrap package from your distribution
or rebuild Bubblewrap for the oldest host you support. Downloading the same
archive again will keep the same library requirements.

If the help check fails without a confirmed version mismatch, check the
executable and its runtime libraries, including libcap. Missing command
options are reported only after the help check succeeds.

### macOS helper directory

The default is `$HOME/Library/Application Support/Cageforge/helpers/VERSION/TARGET`.
Quote paths containing spaces. Run `cageforge-cli helpers` as the signed-in
user. For a custom path use the physical directory shown by `pwd -P`.
A path through a symbolic link such as `/var` can fail verification.

The helper archive contains `cageforge-macos-helper`. A first `check` or
`run` can prepare it. The executable can remain in the cache after
the temporary launchd service has gone away. Stop running commands before
removing it. No persistent administrator installation is required.

### Windows helper directory

The default is `%LOCALAPPDATA%\Cageforge\helpers\VERSION\TARGET`.
The helper ZIP contains `cageforge-windows-setup.exe` and
`cageforge-windows-command-runner.exe`. Keep the pair from one release and
architecture together. The portable CLI ZIP also includes `cageforge-cli.exe`.

Prepare the cache as the user who will run Cageforge. A cache created by
another account fails ownership checks, even if you can read the files.
Choose an empty directory under your own account to recover. Cageforge
leaves ownership and permissions on existing entries unchanged.

Use `setup install --helpers-dir PATH` for a verified official pair. Add
`--trusted-manifest FILE` for your own build. Setup copies both executables
to protected storage under `%ProgramData%\Cageforge`. Keep the original pair
and manifest for checks, updates and removal. Later calls that omit your
selection expect the official hashes.

## Installed packages

On Windows, the MSI and PowerShell installer deliver the same three executables as
the CLI ZIP. Cargo and binstall can install the CLI alone. In either
layout the CLI can use the embedded pair. Files found beside the CLI or
on `PATH` cannot override an explicit selection or establish trust.
An [installation warning](0019-cageforge-cli.md#cli-installations)
about a mixed directory does not identify the pair used for a launch.

The Python wheel and JVM package use release hashes embedded in the
native library. Creating a backend verifies its selection even if the
caller never requested a separate integrity check. A configuration review
can finish before the backend exists.

The [Python adapter](0021-cageforge-python-binding.md#native-helper-distribution)
checks `bubblewrap-COPYING` in the Linux wheel. Explicit helper sets take
priority over `CAGEFORGE_NATIVE_DIR`, then the wheel. The environment variable
selects a managed directory even inside a wheel. Managed directories do
not require a separate license file for verification. The
[JVM loader](0020-cageforge-java-binding.md#native-helper-distribution)
selects the JAR resources independently.

Check the directory and each open file. Reject links, cache records and
pending transactions in a package. The owner can be the current user,
root on Unix or the built-in Administrators group on Windows.

On Linux and macOS, a package installed with `umask 002` can contain
group-writable helpers (`0775`). Accept them only as input to a private
copy checked against the compiled hashes. Reject world-writable inputs.
Keep macOS ACL checks and Windows access checks. These rules assume that
the host trusts its interpreter and native library. They authenticate the
helpers only.

This selection is read-only. Cloning the selection preserves its checks.
Exporting the manifest transfers only the pins. Explicit directories, cache
writes and removal still require the current user's directory.

## Trust and recovery

For an explicit directory, use the independently supplied manifest first,
then the build result retained by this process, then the compiled release
hashes. Stop if the selected pins fail. A local `manifest.json` records
provenance and must agree with the trusted pins.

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

Create new Windows cache directories with a protected, inheritable access
list limited to the owner, SYSTEM and Administrators. Keep existing ACLs
intact and verify access before writing.

Reject unsafe permissions, redirected paths, linked files and unsupported
filesystem checks. Serialize writers per directory. Validate and stage all
components before committing. A pending record blocks use of a partially
published set. Explicit replacement repairs a recognized set with the same
layout. A malformed record or unknown layout requires separate inspection.
Removal touches only verified managed components and metadata. Preserve other
files, the lock, other versions and unrelated directories.

## Native boundaries

| System | What runs |
| --- | --- |
| Linux | The backend hashes sealed copies of the hardening helper and any selected bundled Bubblewrap before use. A compatible system Bubblewrap still takes precedence by default. |
| macOS | `launchd` starts a verified copy from a private directory outside the source directory. The package can be read-only. |
| Windows | Setup verifies both source executables before elevation. The elevated helper checks them again. Launches that need setup check the protected copies against the selected hashes. |

Only explicit setup can change the owner's Windows installation. Removing
a cache must preserve an independently trusted path to uninstall.
`helpers remove --yes` removes the verified cache files for one version
and target. It keeps CLI installations, other versions and protected
Windows files. See the [uninstall guide](https://github.com/m62624/cageforge/blob/main/INSTALL.md#uninstall).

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
archive uses the pinned Bubblewrap source built by `cageforge-bwrap` on
the release baseline for each architecture. Use the same executable and
digest in the CLI, native archives, Cargo packages and language bindings.
Each helper archive has its own `.sha256` sidecar and a matching entry in
`sha256.sum`. The CLI archives remain separate. Check the complete merged
upload list and compare the draft's asset names, sizes and SHA-256 digests
against the local files before publishing packages to registries.

Validate all six archives, the Cargo packages, installed CLIs and a standalone
application built from an isolated registry before publication. The application
must work offline with no CLI, Cargo or checkout on its runtime search path.
On Windows it explicitly installs and removes the sandbox. Recheck the
packaged payloads before publishing with the trusted registry identity.
