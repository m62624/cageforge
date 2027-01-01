# Specification 0014: Linux Backend Implementation

On Linux, `LinuxBackend` builds a separate process and mount boundary for each prepared request. The trusted helper applies the final restrictions before exec.

- Select the backend with the Linux compilation target. Choose system or staged Bubblewrap independently.
- Verify executables and probe the required kernel operations before starting the command.
- Enforce both policy layers in the mounted view. Deny an unsupported shape or unavailable control.
- Confirm termination before releasing mounts, gateway routes and protected paths.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-linux/backend.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/src/backend.rs) | Preparation and spawn |
| [`cageforge-linux/bwrap.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/src/bwrap.rs) | Executable checks and launch arguments |
| [`cageforge-linux/filesystem/mod.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/src/filesystem/mod.rs) | Mount order and masks |
| [`cageforge-linux/hardening/seccomp.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/src/hardening/seccomp.rs) | Architecture-specific syscall filters |
| [`cageforge-linux/hardening/offline_ipc.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/src/hardening/offline_ipc.rs) | Offline socket rules |
| [`cageforge-linux/network/mod.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/src/network/mod.rs) | Gateway and bridge |
| [`cageforge-linux/process.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/src/process.rs) | Reaping and recovery |
| [`cageforge-linux/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/src/error.rs) | Lowering, transport and hardening failures |

## Direct Rust use

Use `cageforge_linux` as the only direct dependency for a Linux backend.
The crate exports the command and policy types, composition, runtime
context and execution traits. Prepare a `BackendRequest` with the
effective sandbox. Pass the prepared request to the same backend instance.
Wait for the child and check the exit code separately from launch errors.
See [the native example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/examples/linux_read.rs).

## First run

Use the release CLI as your normal user. It carries the launcher and a
Bubblewrap fallback. Run `cageforge-cli doctor` before changing permissions.
If the host prevents user namespaces, mounting procfs or dropping capabilities,
downloading another helper will not fix that restriction. WSL1 lacks the
required isolation.

`doctor` shows the Landlock ABI and checks two offline policies.
If only Unix sockets are unavailable, you can still run offline without
socket grants. Use `check` with your profile on the destination host.

To test read access, use an empty directory with `CAGEFORGE_CONFIG` unset.
Save `start`, `ready` and `done` on separate lines in `job.log`.
The program can read the whole directory. Run this command.

`cageforge-cli run --read . -- /usr/bin/grep -n ready job.log`

Expect `2:ready` for line 2. The program exits with code 0.

Before uninstalling, use `helpers remove --yes` if you want to clear the
current cache. Then use `brew uninstall cageforge-cli` or
`cargo uninstall cageforge-cli` for that package manager. For the shell
installer or a manual extraction, remove the installed CLI executable.
A system installation of Bubblewrap remains available to other applications.

## Host requirements

[Bubblewrap](https://github.com/containers/bubblewrap) creates the requested [Linux namespaces](https://man7.org/linux/man-pages/man7/namespaces.7.html). The
[resource contract](0015-bundled-bubblewrap.md) covers system and embedded executables. A supported
binary alone cannot prove that the host permits user namespaces, PID and IPC
isolation, a private network or procfs mounts. WSL1 lacks the required boundary.
The backend checks flags and operations separately.

| Failure | What failed |
| --- | --- |
| `BubblewrapGlibcIncompatible` | The selected executable requires a newer glibc than the host provides. |
| `BubblewrapHelpFailed` | The help command exited unsuccessfully. Inspect the status and check the runtime libraries. |
| `BubblewrapIncompatible` | The help command succeeded but a required command-line flag is missing. |
| `NamespaceUnavailable` | The host denied the specified namespace. |
| `ProcMountUnavailable` | The required procfs mount failed. |
| `CapabilityDropUnavailable` | The child cannot drop its capabilities. |
| `KeyringIsolation` | The helper cannot establish a private session keyring. |

The backend checks the device and inode of the executable it probed. It
snapshots Bubblewrap and the helper into sealed files. No writable snapshot
descriptor survives launch. Each launch receives its own helper read position.
Bubblewrap copies the helper with mode `0500`. Only explicit descriptors cross
exec. Keep mount sources close-on-exec in the application.
In the child, use [close_range](https://man7.org/linux/man-pages/man2/close_range.2.html)
with `CLOSE_RANGE_CLOEXEC` before mapping approved descriptors.
Apply the same rule to probes. The helper marks all descriptors above
standard I/O close-on-exec again before starting the command. This retires
the sealed launcher image and keeps control sockets out of descendants. Stop if the kernel cannot set the flag
(Linux 5.11 or later, or a kernel with this feature backported).

Every launch uses `--cap-drop ALL` and `--disable-userns`, including launches
from UID 0. Verify the effective, permitted, inheritable, bounding and ambient
sets. Reject a host that allows a nested user namespace to restore privileges.
Use a separate IPC namespace for System V resources. Prevent a controlling
terminal from becoming a channel to the host.

## Sessions and system paths

Like the local process registry in `exec-server/src/local_process.rs`, a
session owns its children. Close admission and wait for pending launches
before stopping them. Share the verified Bubblewrap and helper snapshots
until shutdown. Keep mounts, namespaces, streams, timers and gateways
local to each launch. Prepare a new request for every command.
A launch grant applies to one command tree. A session grant changes access
for [future commands](#access-changes-in-a-session).

Like `linux-sandbox/src/launcher.rs`, select and verify launchers before
reuse. Scope the selection to one immutable Sandbox. Share sealed executables
between concurrent sessions. The last session releases them unless a OneShot
has pinned the pair to that configuration. Release that pair when the last
configuration handle closes. Never retain mount leases or policy decisions
in this cache. Retry failed initialization. Probe outside the cache lock.

The platform defaults in `linux-sandbox/src/bwrap.rs` include all of `/etc`.
Keep Minimal unchanged. Standard adds existing `/sbin`, `/etc/ssl/certs`,
`/nix/store` and `/run/current-system/sw` as read roots. Accept the merged
`/usr/sbin` alias and Nix store targets. Exclude unrelated redirects.
Custom starts with no system paths. Explicit grants and denials still apply.

## Filesystem

Apply [both immutable layers](0010-policy-composition.md) to the resolved working directory and every
mount. Reject unverified external ownership. Start a restricted view with
tmpfs. Bind roots in specificity order. Apply narrower read-only mounts and
masks after writable parents. Remount `/` read-only last. Explicit writable
child mounts retain their own modes.

When only a file or subdirectory is granted under an owner root, expose
the parent as a private, traversal-only directory. Create the file mount
points before sealing that directory read-only. Keep explicit denials
inside any granted subdirectory. Pin a writable file before skipping
directory-only protections such as `.git` beneath it.

Keep each nested writable root and each intervening writable directory as
a separate descriptor-backed mount. Do not infer write access through a
read-only boundary, an empty mask or the private device tree. Ordinary siblings
remain writable. Keep existing file masks and their parent directories pinned
until the helper is ready. Recheck the device and inode of both before
releasing the command. A sibling change alone must not invalidate the launch.

Expand deny globs within the configured scan depth. Include canonical targets
of matching symlinks. Reject unsafe or excessive expansions. Keep host runtime
aliases when the parent mount already supplies the same access. If two
read mounts expose the same directory, mask each denied path in both
views. For example, on a merged `/usr` system, denying `/usr/bin/echo`
also blocks `/bin/echo`. Use the pinned mount source to identify aliases.
Keep independent directories separate. Omit missing platform defaults
only. Explicit paths follow their declared missing-path policy. A skipped
path never implies write access.

For a missing descendant, create missing ancestors inside the namespace.
A synthetic target on the host has a generation-bound lease. Give each
`--ro-bind-data` mask a distinct descriptor. Protect existing and absent paths
against writes, replacement and creation. Reject mutable symlinks in the
protected path chain. Verify the pinned object before cleanup. Never remove an
unverified host path. The Git metadata exception requires the explicit policy
setting and remains subject to the outer ceiling.

## Helper and hardening

The trusted helper sets its dumpable flag to zero. Disable core dumps for
helper and command. Replace the inherited session keyring even for otherwise
unrestricted launches. Set [no_new_privs](https://docs.kernel.org/userspace-api/no_new_privs.html) before unprivileged
[seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html) installation. Select the syscall table by architecture.

The completed policy, local IPC trace and `clone3` filters apply the same
conditions and actions to native and x32 calls on x86-64. Include the distinct
compatibility syscall numbers and their legacy aliases. Preserve the kernel's
result for calls outside the policy. Decode both ABIs before evaluating a
traced Unix socket address. Offline and proxy-routed commands also deny
`request_key`, including when explicit Unix sockets are enabled. Direct mode
does not add that denial. Replacing the session keyring is an independent step.

The helper establishes a [ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html) relationship before readiness. It
sets `PTRACE_O_EXITKILL` and follows fork, vfork, clone and exec. Set the
options on each tracee before releasing it. The filter allows only the initial
`PTRACE_TRACEME` operation. Deny untraced clone and return `ENOSYS` for
`clone3`. Keep the tracer across exec because an exec can reset dumpability.
A setup failure produces a typed error before workload execution.

Before the command is released, the authenticated helper channel carries a
framed setup result. A rejected setup includes a stable typed failure category
and the originating OS error number when one exists; `stderr` is supplemental
diagnostic output and is not the error API. Unknown tags and failure codes fail
closed. Authentication failures themselves are not sent over an untrusted or
unverified channel.

After release, the same authenticated channel carries either the command's raw
wait status or a stable typed helper-runtime failure with its originating OS
error number. A helper-side command-start, command-wait, or trace-supervision
failure must never be represented as the user command's exit code; in
particular, an internal command-start failure cannot be confused with a real
command that exits with status 126. A missing, truncated, or unknown runtime
frame is a typed transport failure. After successful delivery the parent reports
the error once. The helper writes its own error to stderr if delivery fails.

## Network and local IPC

- Plain offline mode isolates the network namespace and denies pathname
  endpoints. Process-local stream and sequenced-packet socketpairs remain
  available. This mode has no Landlock prerequisite.
- Offline access to an explicit pathname socket requires
  `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` from [Landlock ABI 9](https://docs.kernel.org/userspace-api/landlock.html). Probe the
  right on the running kernel, independent of the reported ABI. If the
  probe fails, return `linux_offline_unix_socket_unavailable` before launch.
  Pin each existing socket in the mounted view. Install the ruleset before
  exec. The client
  calls `connect` itself, which preserves its peer credentials. IP sockets
  and listening endpoints remain unavailable. Resolve the socket again
  for each command, including commands in the same session.
- For direct or routed policies with restricted pathname access, a seccomp
  trace event sends `connect` and `bind` decisions to the helper. Read a
  bounded `sockaddr_un`. This check compares the requested name. It cannot
  bind an offline grant to the socket the kernel resolves. Never use it
  as a fallback for an offline grant. Reject malformed, relative and abstract addresses.
  Deny standalone datagram and sequenced-packet endpoints. Mask socket flags
  before comparing types. See the [local IPC contract](0023-local-ipc-capability.md).
- Direct access retains host networking only when the effective IP policy
  permits it. For routed traffic, use a private namespace, an authenticated
  Unix/TCP bridge and the [gateway](0013-network-proxy.md). Direct child traffic cannot reach
  host destinations outside the gateway.

[CIDR restrictions](0006-policy-model.md#cidr-network-rules) in the
request or an owner limit require Proxy for enabled IP access.
The command and its children must use HTTP, CONNECT or SOCKS5 through the
bridge. A subnet grant never opens direct sockets to the host network.

Each command keeps its own bridge. Its gateway counts traffic against
the [session limits](0013-network-proxy.md#session-limits).

Mount only the pinned gateway socket inode read-only. Unlink its host name
and remove its empty directory after readiness and before releasing the
command. A failed unlink rejects launch. Keep each command's token, ingress,
resource budget and cancellation state separate. Release relay slots on
either peer's failure. Bound gateway startup and shutdown.

## Environment

Select the Linux core variables before applying the prepared transformation.
Use only the prepared cwd, native argv and stream routing. Apply proxy
settings after environment filtering.

## Access changes in a session

Each command starts in a fresh Bubblewrap boundary. The session can reuse
sealed helpers. It must resolve mounts and expand deny patterns for the
current policy on each launch. Keep the previous namespace and temporary
directory until the last command admitted under that policy has finished.

A shell waiting for input still owns its namespace. Its next child inherits
the same mounts. After [session approval](0025-dynamic-permission-escalation.md),
only commands admitted by the host under the new policy get the new mounts.
To give a running service new mounts, stop it when safe and start it again
from the updated session. See [session lifetime](0018-cageforge-facade.md#session-lifetime).

This retains the parent-death and PID namespace behavior of
`linux-sandbox/src/bwrap.rs` and `launcher.rs` in the pinned baseline.
Cageforge requires native completion and cleanup before it reports idle.

## Child lifecycle confirmation and recovery

`LinuxChild::kill` is a confirming operation: it requests termination of the
Bubblewrap boundary, waits for the child handle to report exit within the
bounded boundary wait interval, and only then starts cleanup. A successful
return therefore means that the boundary has been reaped, not merely that a
signal was sent. The state records that the child was reaped so a later
cleanup failure or detached recovery owner never attempts a second wait on the
same child.

Keep the command result until the caller drops the child. The watchdog uses
a pidfd to stop the Bubblewrap boundary. A signal can succeed after exit.
Report a timeout only when the watchdog sent SIGKILL and the boundary
terminated with that signal. Preserve an earlier exit on a late poll.
Read the command's code or signal from its status frame. An explicit stop
that reaps Bubblewrap without a command status returns
[`ChildCompletion::Terminated`](0011-backend-api-contract.md#process-ownership).
A missing frame during a normal wait remains a protocol error.

Cleanup is transactional with respect to enforcement ownership. Watchdogs,
gateway runtimes, protected-path monitors, and synthetic mount targets remain
owned when their cleanup returns an error; a detached recovery owner retries
termination and cleanup. A failed cleanup must not clear a guard while the
associated boundary or host-side protection may still exist.

Abrupt application death bypasses these Rust destructors. The retained upstream
`--die-with-parent` and PID-namespace boundary must still terminate its owned
processes. Shared synthetic-target recovery must discard the dead process's
generation-bound marker without removing a target held by another live
instance; the last live owner's cleanup then removes the exact empty target.

## Verification and upstream correspondence

Run native checks in a disposable Linux VM. The separate offline IPC job
requires the Landlock right and a real authorized socket. Test denied
controls, concurrent launches, loss of an owner and last-owner cleanup.
A compile check cannot establish native enforcement.

The baseline in [UPSTREAM.md](https://github.com/m62624/cageforge/blob/main/UPSTREAM.md) covers the following areas.
Cageforge owns the implementation and uses the official Bubblewrap source.

| Codex area under `codex-rs/` | Cageforge behavior |
| --- | --- |
| `core/src/exec.rs` | Preserve the command's native status. Return a typed deadline error or confirmed stop without manufacturing a command status. |
| `sandboxing/src/manager.rs`, `linux-sandbox/src/launcher.rs` | Backend-bound preparation replaces product request translation. |
| `linux-sandbox/src/bwrap.rs` and `helper_mounts.rs` | Anchor nested writable paths and check file-mask parent identity. Cageforge checks each fresh launch at the helper handshake without caching a prepared helper. |
| `linux-sandbox/src/bwrap.rs` | Keep traversal-only parents and nonrecursive read-only remounts. Cageforge also handles individual read and write files under a masked owner root and reapplies denials after either kind of bind. |
| `sandboxing/src/bwrap.rs`, `linux-sandbox/src/linux_run_main.rs` | Mounts, masks and namespace setup use pinned executables, isolated IPC, explicit capability drop and no nested user namespaces. |
| `linux-sandbox/src/seccomp.rs`, `process-hardening/src/lib.rs` | Preserve ABI and key-request restrictions. Cageforge also covers IPC tracing, offline socket grants, lifetime tracing and a private keyring. |
| `linux-sandbox/src/proxy_routing.rs` | Ingress uses a per-launch key, an unlinked socket and bounded relay cleanup. |
| `bwrap` | The separately licensed source and staging process follow [the build contract](0015-bundled-bubblewrap.md). |

## Native helper distribution

The Linux crate declares the [release layout](0027-native-helper-distribution.md#host-contract).
An independently pinned hardening helper can also be used on its own with
a compatible system or bundled launcher. Fail before launch if neither works.

Codex's Linux launcher can dispatch through its current executable. Cageforge
uses the separate `cageforge-linux-helper` executable for the CLI and facade.
Keep the authenticated handoff, sealed snapshots, seccomp and namespace checks.
For an installed binding, use the release digests compiled into the native
library. For a trusted local build, use the host's selected digests. Check
the sealed helper before launch and the sealed bundled Bubblewrap before
probing it. Its adjacent `bwrap.sha256` alone cannot authorize a replacement.
Keep using the same sealed files for the lifetime of that backend.
See the [resource lifecycle](0027-native-helper-distribution.md).

### Shared deny scans

As in the OpenAI Codex comparison at
`8aedba0c4f5e0f52abb8e49388d9cc8b1f84ec1e`,
`linux-sandbox/src/bwrap.rs`, one traversal serves compatible patterns
and retains both logical and canonical targets. Cageforge charges the entry
and match budgets separately to each original pattern across its roots.
Depth is relative to the static root. Device and inode cycle detection is
scoped to the active ancestry so distinct symlink aliases remain visible.
Mount ordering remains stable by depth and path, with descriptor pinning
and full policy checks before launch.
