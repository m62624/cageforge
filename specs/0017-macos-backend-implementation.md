# Specification 0017: macOS Backend Implementation

`MacosBackend` installs a separate Seatbelt profile and owns a launchd coalition for each prepared command.

- Require a working sandbox executable, helper, coalition APIs and generation-bound signaling.
- Lower both policy layers. Reject unsupported ownership or an unsafe path before launch.
- Authenticate the helper and adopt the coalition before sending the command.
- Retain ingress reservations through confirmed termination.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-macos/backend.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/backend.rs) | Capability checks |
| [`cageforge-macos/seatbelt.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/seatbelt.rs) | Profile construction |
| [Seatbelt policies](https://github.com/m62624/cageforge/tree/main/crates/cageforge-macos/assets/seatbelt) | Fixed profile fragments embedded at compile time |
| [`cageforge-macos/runtime.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/runtime.rs) | Fixed runtime roots |
| [`cageforge-macos/network.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/network.rs) | Per-launch gateway |
| [`cageforge-macos/process/launchd.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/process/launchd.rs) | Service registration |
| [`cageforge-macos/process/descriptors.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/process/descriptors.rs) | Descriptor transfer |
| [`cageforge-macos/process/coalition.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/process/coalition.rs) | Descendant ownership |
| [`cageforge-macos/denial_log.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/denial_log.rs) | Optional observations |
| [`cageforge-macos/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/error.rs) | Seatbelt, helper and launch failures |

## Session lifetime and runtime roots

Like `sandboxing/src/seatbelt.rs` in the baseline, build a new policy for
each command. Share backend configuration only within one Sandbox. Recheck
the configured Seatbelt path at launch. Verify and stage the managed helper
for every new service. Keep its authenticated connection, coalition, gateway
and descriptors independent.

As in the baseline `sandboxing/src/seatbelt_base_policy.sbpl`, a shell and
its children inherit the same profile. This includes children the shell
starts after it waits for input. A [session grant](0025-dynamic-permission-escalation.md)
changes the profile for future host commands only. A launch grant applies
to one command tree. A new approval can restore access withdrawn by
`apply()`. Initial and owner denials remain in force.

Keep each launchd service until its tree has finished. A waiting shell
keeps the session busy. Close stops admission and waits for cleanup.
Shutdown also terminates the session's own trees. Confirm removal of the
job and its coalition before reporting idle.
See [session lifetime](0018-cageforge-facade.md#session-lifetime) for a script
that waits while the host changes permissions.

The read defaults in `seatbelt_read_only_platform_defaults.sbpl` inform
Standard. Include existing system tool and library directories, system
frameworks and the two conventional library locations. Skip optional
symlinked roots. Minimal uses `/usr/bin`. It does not grant all of `/usr`.
Standard also checks `/usr/local/lib` and `/opt/homebrew/lib`.
Custom replaces the portable system paths. The fixed Seatbelt rules
for system commands and the loader still apply.

The system command directories are `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`
and `/usr/libexec`. On macOS, `/bin` and `/usr/bin` are distinct, as are
`/sbin` and `/usr/sbin`. A rule on one directory does not apply to the other.
The upstream base profile allows `process-exec` globally. Cageforge
limits it to the system command directories and readable paths in the
effective policy. Exclude denied files, directories and glob matches
from both sets of rules, even when a shell starts the program.

The platform defaults above grant directory reads under `/etc`. Limit
the fixed policy to named files. Permit LibreSSL to read its system
`openssl.cnf` and `cert.pem` without granting access to the TLS directory.
Keep user installations and temporary directories out of the fixed
baseline. Apply the same path filters and denials to reads and code
loading under each Standard root.

## Direct Rust use

Use `cageforge_macos` as the only direct dependency for a macOS backend.
The crate exports the command and policy types, composition, runtime
context and execution traits. Prepare a `BackendRequest` with the
effective sandbox. Pass the prepared request to the same backend instance.
Wait for the child and check the exit code separately from launch errors.
See [the native example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/examples/macos_read.rs).

## First run

Run the CLI as your regular user in a session with a user launchd domain.
Each command starts a private copy of the verified helper. Its temporary
service supervises the command and its descendants.

If `doctor` reports a missing `/usr/bin/sandbox-exec` or unsupported process
identity checks, reinstalling the cached helper cannot supply these OS
facilities. Use `check` with the intended profile to test Seatbelt preparation
before starting the program.

To test read access, use an empty directory with `CAGEFORGE_CONFIG` unset.
Save `start`, `ready` and `done` on separate lines in `job.log`.
The program can read the whole directory. Run this command.

`cageforge-cli run --read . -- /usr/bin/grep -n ready job.log`

Expect `2:ready` for line 2. The program exits with code 0.

For a clean removal use `helpers remove --yes` before uninstalling the CLI.
Homebrew removes its own manual page with `brew uninstall cageforge-cli`.
Use `cargo uninstall cageforge-cli` for Cargo or delete the executable
installed by the shell script. Remove any manual page you exported yourself.

## Host and policy

Use the fixed `/usr/bin/sandbox-exec` path or a configured absolute regular
file. Reject missing executables and symlinks. Never search `PATH`. Pass the
closed profile with `-p` and paths separately with `-D`. The
[Swift Package Manager implementation](https://github.com/swiftlang/swift-package-manager/blob/main/Sources/Basics/Sandbox.swift) illustrates the same system
command. Apple can change the available operations. A failed profile or
missing API produces a typed error. No unrestricted launch follows.

Intersect both layers before generating positive Seatbelt rules. Validate
the native spelling and reject NUL, parent traversal and unsupported aliases.
A directory in one layer and a single file in the other grant at most that
file. Leave the directory and its siblings under the default deny. Only an
explicit denial blocks the entire subtree, whichever layer supplied it.
Preserve read-only carve-outs from both layers even when only a descendant
of their root is writable. Guard
a writable root against replacement. Protect ancestors of read-only, denied
and protected descendants against rename. Allow user-preference IPC only with
unrestricted filesystem access. Backslashes are ordinary glob characters.

Combine write exclusions from all effective roots, including an explicit
temporary directory that covers a workspace or sits inside one. A broader
grant cannot re-enable writes to a nested read-only entry or protected
metadata. An ordinary read rule inside a writable directory excludes its
subtree from that grant. A more specific write rule can grant a subdirectory
of the read scope, subject to both layers and explicit exclusions. An
allowed sibling retains its ordinary permissions.

For a restricted filesystem, deny `F_MAKECOMPRESSED` and `F_TRANSFEREXTENTS`
with `system-fcntl` even on read-only file descriptors. Leave ordinary
descriptor queries available. Apply the rule to the final profile, including
traced commands, without adding it to unrestricted filesystem access.

The fixed profile may grant only the explicit read-only system paths required
for process startup and ordinary runtime loading. It must not grant write
access to conventional temporary directories: `/tmp`, `/private/tmp`,
`/var/tmp`, or `/private/var/tmp`. Temporary write access is added only by an
effective `tmpdir` or `slash_tmp` scope. Native tests must prove that an
unlisted conventional temporary path remains unavailable to a restricted
command.

The fixed runtime compatibility baseline also includes the read-only
`kern.sysv.semmns` sysctl. Python's `ProcessPoolExecutor` queries this value
through `sysconf` before creating workers, so denying it would break a common
standard-library operation even when POSIX semaphores themselves are allowed.
This is an internal macOS compatibility rule, not a user filesystem,
network, or approval capability; it is not configurable through TOML and is
not included in `PermissionGrant`.

For a user-installed Python, Node.js or other toolchain, grant read
access to the program and its libraries. Cageforge uses the same
[Seatbelt path rules for loading code](0024-macos-program-loading.md)
as for reading files. The upstream platform defaults list system frameworks
and libraries explicitly. Cageforge also allows executable mappings under
the exact paths the effective policy makes readable.

Compared with Codex's restricted platform defaults, Cageforge intentionally
does not grant write access to the conventional temporary directories and
does not grant unrestricted access to `/dev/fd`. The former is supplied only
by an effective temporary-directory scope; the latter is limited to the
explicit standard streams exposed by the command API. These
are deliberate narrower native rules, not omitted runtime requirements.
Codex's app-sandbox extension predicates are also not included: Cageforge has
no portable input that authorizes ambient app-sandbox extensions, and honoring
them implicitly could widen the effective filesystem policy without a
corresponding Cageforge scope.

Unrestricted filesystem access is supported only when Seatbelt's explicit
unrestricted profile is selected and the effective policy is unrestricted.
An external filesystem owner is never treated as unrestricted local access.

## Network and local IPC

Disabled IP networking permits only explicitly authorized local endpoints.
An offline pathname grant allows outbound connection to that exact socket.
It confers no bind or listen right. See [local IPC](0023-local-ipc-capability.md).

Allow direct networking only when neither layer narrows domains, local
addresses or Unix sockets. Otherwise use a separate authenticated ingress
per launch. Seatbelt allows that ingress port and the exact authorized Unix
paths. Inject the proof inside ingress. Keep it out of argv and environment.
The [gateway](0013-network-proxy.md) checks the selected address before connect.

A [CIDR restriction](0006-policy-model.md#cidr-network-rules) in either
the request or an owner limit keeps enabled IP access on Proxy.
Seatbelt permits the command and its descendants to reach the private
listener. The gateway checks the requested subnet and port. An approved
change affects later launches only.

Each launch has its own policy, key, listener and gateway limits. Gateways
in a session share its [network budget](0013-network-proxy.md#session-limits).
If the client disconnects during a reply, stop forwarding and release
both the ingress permit and the session slot.
Dropping one child closes and joins only its own runtime. A second instance
cannot reuse the first instance's policy merely because both are on loopback.
The owning `GatewayRuntime` also retains a duplicate of the bound listener
until the gateway thread has been joined successfully. This keeps the
Seatbelt-authorized ingress port reserved if the gateway exits unexpectedly;
the port is reusable only after confirmed gateway cleanup.
Gateway startup uses a bounded readiness handshake. Runtime-construction and
listener-registration failures are sent through that handshake as typed
errors; a gateway that produces no readiness result is rejected after its
startup deadline rather than blocking the caller indefinitely.
Gateway shutdown is also bounded. If one shutdown attempt cannot join its
runtime within the cleanup deadline, the owning child or recovery owner keeps
the gateway handle and retries; it never treats an unjoined runtime as clean.

## Process ownership

Use a per-launch user-domain [launchd job](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) with its own Mach service.
No privileged installation is required. Register the verified launch helper selected by the host. Verify the peer with the kernel audit identity,
including its PID generation. Reject unrelated clients without consuming
the intended exchange. The helper must report its own distinct coalition.
Adopt it before approving launch. Process group membership cannot establish
ownership after a session change.

Use `proc_signal_with_audittoken` to signal the verified generation. Reject
a missing API or mismatched generation. Never retry against a numeric PID
alone. Deny submission of another launchd job even under otherwise unrestricted
filesystem and network policy.

An outgoing XPC request must move into the exchange, with no remaining mutable
dictionary access in its caller, even when the exchange times out while native
delivery is pending. Received messages are a separate read-only type. Unsent
request destruction releases its duplicated descriptors; received message
ownership may retain an additional descriptor reference until that message is
dropped. Channel disconnection and elapsed exchange deadlines remain distinct
errors rather than being reported interchangeably as timeouts.

The helper execution handoff is a typed state machine: identity exchange and
coalition adoption precede launch approval; exactly one launch is accepted;
running, terminating, and confirmed-exit states are distinct. Retrying a
request must not create another command. The command payload preserves native
argument, environment, and directory bytes without UTF-8 replacement. It
contains the already-lowered executable and arguments, not a second policy
interpreter or a shell command string. Standard streams and ingress listeners
travel as explicitly named descriptors outside that byte payload.

The transport envelope is limited to 8 MiB, matching the Windows runner's
transport budget. This is an IPC allocation bound, not a limit on TOML input
or policy size. Both the sender and receiver must reject larger frames before
copying them into transport buffers. XPC integer/data fields must have their
expected native types: the native integer getter's zero result for an absent
or wrong-type field must never become a successful response. Unknown message
tags, incompatible versions, truncated fields, trailing data, invalid native
strings, and an impossible timeout must produce distinct typed failures.

The helper owns direct-child reaping, an independent deadline and a duplicate
of every authorized ingress listener. Check for a completed command before
starting timeout cleanup. Keep its exit status across cleanup attempts.
Check the application's PID generation
to detect parent death. The application holds a separate recovery handle.
On timeout, kill, drop, launch failure or parent death, terminate the entire
coalition, including detached descendants. Remove the job registration before
accepting a zero-task count. On removal failure, still attempt termination.
Retain recovery ownership until shutdown is confirmed. Release the gateway
and its port last. Retain the [completion](0011-backend-api-contract.md#process-ownership)
on the child after closing XPC. Subsequent waits return the native status,
a confirmed `Terminated` result or the command timeout without reconnecting.

## AppKit windows

The [AppKit check](https://github.com/m62624/cageforge/blob/main/ci/native/macos-appkit-probe.py)
first runs a small window on the host. If the window draws successfully,
the check runs the same executable under Seatbelt with Offline and Proxy.
Each run must report a paint event on a visible, numbered window and exit
successfully to count as a draw. If the host cannot draw a window, the
check reports that the comparison is unavailable.

The check does not send keyboard input or make network requests.
The [private display setting](0008-command-model.md#graphical-applications)
applies only to Linux.

## Observations

Optional tracing reads the [unified log](https://developer.apple.com/documentation/os/logging) for a per-launch opaque deny
message. Only matching reports produce file or network observations. Visibility
and delivery depend on the OS. A collector failure cannot change the exit
status or standard streams.

## Frozen upstream correspondence

The reviewed revision is recorded in [UPSTREAM.md](https://github.com/m62624/cageforge/blob/main/UPSTREAM.md).

| Codex area | Behavior reviewed | Cageforge decision |
| --- | --- | --- |
| `codex-rs/core/src/exec.rs` | Process results and deadlines | Keep the native status, timeout or confirmed stop after coalition cleanup. |
| `codex-rs/sandboxing/src/seatbelt.rs` | Seatbelt command construction, closed-by-default policy, filesystem scopes, protected paths, glob denials, Unix sockets, and proxy-port rules | Independently reimplemented against `EffectiveSandbox`; no Codex command/profile types are exposed |
| `codex-rs/sandboxing/src/seatbelt_base_policy.sbpl` | Required loader, process, device, preference, IPC, and system-service allowances | Re-authored as Cageforge policy text and reviewed for the supported command contract |
| `codex-rs/sandboxing/src/seatbelt_network_policy.sbpl` | Minimal network service allowances needed by macOS clients | Re-authored and composed only with the selected effective network mode |
| `codex-rs/sandboxing/src/seatbelt_read_only_platform_defaults.sbpl` | Minimal system/framework visibility for restricted commands | Re-authored as Cageforge's fixed read-only runtime policy; it is never used to grant workspace access |
| `codex-rs/sandboxing/src/manager.rs` and `src/spawn.rs` | Platform selection and process handoff | Replaced by `SandboxBackend`, backend-bound preparation, and `MacosChild`; PTY remains outside the portable API |
| `codex-rs/utils/pty/src/process_group.rs` | macOS process-group member enumeration and per-member fallback after `EPERM` | Replaced for command ownership by an isolated launchd coalition and generation-bound member signalling; group membership alone cannot retain detached descendants |

Every retained behavior must have an allowed and denied black-box test on a
macOS runner. Any Seatbelt rule whose effect cannot be demonstrated on the
supported runner is not advertised as a capability.

The native suite covers preference IPC, root replacement, protected ancestor
rename, overlapping scratch and workspace rules, and descriptor mutations.
The `seatbelt_fcntl_tests.rs` behavior applies to Cageforge's restricted
profiles. Scratch grants remain explicit in Cageforge.

## Native helper distribution

The macOS crate declares one Cargo binary, `cageforge-macos-helper`, for
the [release and custom layouts](0027-native-helper-distribution.md#host-contract).

Retain the trusted `/usr/bin/sandbox-exec` boundary used by Codex.
Cageforge also registers a helper with launchd. For a managed set,
verify the Mach-O image against the [selected manifest](0027-native-helper-distribution.md)
at every launch. Use the same procedure for packaged helpers and custom builds
with independent pins. The source directory can be read-only.

Create a private registration directory (0700) under the signed-in user's
system temporary directory. Use `_CS_DARWIN_USER_TEMP_DIR` independently
of the caller's `TMPDIR`. Create a new executable (0500) and keep the
property list in the same directory. Check ownership, modes and extended
ACLs. Before bootstrap, compare the executable byte for byte with the
verified image and confirm its file identity. Preserve the embedded code
signature. Reject a mismatch without falling back to the source path.

After XPC authentication and coalition adoption, unlink the temporary
executable before sending the command. Cleanup checks the recorded file
identities and leaves replacements and unrelated entries untouched.
An application using `with_helper_executable` supplies its own trusted
standalone program. Keep the same XPC and Seatbelt checks for that program.

### Profile-local expressions

The comparison with OpenAI Codex at
`8aedba0c4f5e0f52abb8e49388d9cc8b1f84ec1e`,
`sandboxing/src/seatbelt.rs`, distinguishes subtree matches from exact
ancestor rename guards. Cageforge retains its additional create, unlink
and executable exclusions. Each profile may reuse escaped subtree patterns
and emit identical exact ancestor guards once. Indexed exclusions keep the
original parameter numbers and every nested restriction. Rendering requires
no directory enumeration or cross-launch cache.
