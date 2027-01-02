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

## Graphical applications tested with Cageforge on Linux

Compare [display isolation and network modes across platforms](0008-command-model.md#graphical-applications).
On a Linux desktop with KDialog installed, run
`cageforge-cli run --gui auto -- /usr/bin/kdialog --msgbox "Hello from Cageforge"`.
Choose `x11` or `wayland` to require a particular client protocol. The viewer
can use a different protocol on the desktop. With `auto`, the client can
choose from the available private protocols. Cageforge starts it once.

| Network mode | Private X11, Wayland or auto |
| --- | --- |
| Offline (default) | The application can use the display without network access. |
| Proxy with an allowlist | Use `--net example.com:443` for one HTTPS destination. The application must use the proxy. |
| Proxy without an allowlist | `--network-mode enabled` keeps the default block on local network access. |
| Direct | Unavailable with a private display. Cageforge rejects the launch. |

These desktop checks used Linux 6.12 and 7.3 for the proxy tests.

| Application | Display and network | Observed result |
| --- | --- | --- |
| Qt 6 and GTK 3 test windows | Private X11 and Wayland, offline | Two windows painted. Each toolkit also accepted Enter and exited. |
| KDialog | Private X11, Wayland and auto, offline | The message appeared. Enter closed it. |
| Static and dynamic X11 clients without XCB | Private X11, offline | Both verified the drawn pixel. |
| Qt 6 test window | Private X11 and Wayland, offline | The viewer delivered a click and keystrokes to the focused window. Input followed the change of focus. |
| Qt 6 HTTP client | Private X11, Wayland and auto, proxy | The client displayed the allowed response (200), received 403 for another name on the same IP and closed on Enter. |
| Qt 6 HTTPS client | Private X11 and Wayland, proxy | The window showed a successful HTTPS response from example.com and closed on Enter. |
| Electron 43 | Private X11, Wayland and auto, proxy | The same app opened outside Cageforge. Inside, it stopped before the first window or network request. |
| GTK Preview | Offline prototype | The window closed but the process kept running. |
| Electron and Chrome | Offline prototype | Neither reached the first window in these tests. |
| Qt over a shared Wayland socket | 0.20.0, proxy | A window opened and accepted keyboard input. |
| Qt over a shared Wayland socket | 0.20.0, offline | No window opened. |

The private display runs used disposable desktops. Results for the earlier
prototype and 0.20.0 describe those builds only. A working toolkit does not
guarantee that every application built with it will start. The viewer does
not provide desktop portals, file transfer, clipboard sharing, audio or GPU
access. Keep the application's own sandbox enabled.

The viewer needs SDL2 and a local desktop. A Wayland desktop also needs
software rendering such as Mesa. An X11 desktop needs its local display
socket, private Xauthority file and X11 locale data. Private Wayland needs
libxkbcommon. Private X11 needs Xvfb and xkbcomp. Both use the system XKB
data. Run `cageforge-cli check --gui auto -- /usr/bin/kdialog` to check
preparation without showing a window or starting KDialog. A missing optional
protocol can reduce the choices in auto mode. A failed integrity or
isolation check stops preparation.

Only the owner can select a [display mode](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#a-private-display-on-linux).
Leave networking disabled or use [Proxy](0013-network-proxy.md). Omit
external socket grants. Each command receives a fresh display, including
after `apply()`. Its descendants share
that display. A close request goes to the application. If the last window
disappears while the command is still running, close the viewer's status
window to stop the command.

## Private display boundary

A display belongs to one command and its descendants. The owner
chooses the client protocols. Neither paths, environment variables nor a
permission request can enable one. The command runs once. Each new command,
even in the same session, gets new channels and a new X11 cookie.

| Component | What crosses its boundary | Lifetime and failure |
| --- | --- | --- |
| Client | Its file policy, standard streams and private display labels. X11 clients in one command share a trust domain. | A fresh stream per connection. Invalid labels fail locally. |
| Command supervisor | An authenticated pair per protocol. Each handoff carries one versioned byte and one connected peer. | From the initial exec stop to command exit. A lost supervisor terminates its tracees. |
| Display service | Private Xvfb or a software Wayland compositor, pinned system runtime and private temporary storage. | One isolated process per enabled protocol. Closing the gate stops client workers. A failed service stops this launch. |
| Viewer | Bounded pixel frames, surface identifiers, geometry and input events. Only this process connects to the local desktop. | One viewer per command. Closing a window requests client closure. Stop ends the command tree. |

The service runs in a separate Bubblewrap mount, PID, IPC and network
namespace without project files, host desktop sockets, session bus or GPU
devices. Drop capabilities and disable nested user namespaces. The service
filter rejects IP sockets, descriptor capture and kernel key requests. Xvfb
listens only inside its private namespace with MIT-SHM, DRI3 and GLX disabled.
The Wayland service accepts only previously connected endpoints.

The supervisor needs seccomp tracing, ptrace, `PIDFD_THREAD` and
`pidfd_getfd`. A missing kernel feature or an outer filter that blocks it
prevents the GUI launch. The supervisor follows
threads and descendants with ptrace and installs its own syscall allowlist
after the initial exec stop. It can no longer open paths or execute programs.
The kernel stops each client connect before execution. The supervisor
captures the stopped thread's open socket description with
[pidfd_getfd](https://man7.org/linux/man-pages/man2/pidfd_getfd.2.html),
checks the socket type and network namespace and reads the destination once.
A matching label selects a freshly created rendezvous in that namespace.
The supervisor connects the captured description and passes only the
accepted peer to the selected service. It never opens a client pathname,
replaces a client descriptor or continues the original connect. A missing
tracer cannot authorize the call. No seccomp user notification or injected
library is involved. External IPC retains its separate Landlock requirements.

With Proxy, the helper starts its authenticated loopback bridge before it
receives display channels. A command can use IPv4 TCP streams to the
bridge for that launch. The supervisor checks the socket and exact loopback
port, then connects the captured socket to the trusted endpoint. The
[gateway](0013-network-proxy.md) resolves destinations, enforces network
rules and accounts for traffic. The viewer and display servers receive no
proxy credentials or new network permissions. Direct networking and
external IPC remain incompatible with private displays.

The following table covers offline commands.

| Client syscall | Ordinary offline | Wayland | X11 | Both |
| --- | --- | --- | --- | --- |
| `connect` | Deny | Emulate Wayland | Emulate X11 | Emulate either |
| `getsockname` | Deny | Deny | XCB address selection | XCB address selection |
| `pidfd_getfd` | No extra filter | Deny | Deny | Deny |
| `sendmsg`, `recvmsg` | Local streams | Filter at relay | Filter at relay | Filter at relay |
| IP sockets, bind, listen, `request_key`, io_uring | Deny | Deny | Deny | Deny |

An X11 authentication failure closes that connection. Losing the server's
control connection ends the display. The relay rejects ancillary data in
either direction on X11. On Wayland it
tracks objects, versions, messages and descriptors in order. It copies
validated shared-memory pixels and keyboard maps into fresh local objects.
The compositor never maps the client file. Each protocol accepts at most 16
simultaneous clients. A direction buffers at most 128 KiB of input and 16
descriptors. Each Wayland connection has at most 32 live pools, 64 MiB per
pool and 128 MiB in total. A keymap fits in 1 MiB. Malformed or stalled
transfers fail closed and release queued descriptors.

The viewer accepts at most eight surfaces, 4096 pixels per dimension,
16 MiB per frame and 64 MiB of retained pixels. Validate lengths before
allocation and reject unknown identifiers and ancillary data. It labels
its own windows and sends keyboard and pointer events only to the focused
surface. Focus loss clears held keys and buttons. Neither the clipboard,
drag and drop, client titles nor commands cross this channel. An empty
window list does not establish command completion.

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
| `linux-sandbox/src/proxy_routing.rs` | Retain explicit loopback proxy routing in a private network namespace. Cageforge authenticates ingress per launch. With a private display the supervisor connects only to that bridge. |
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
