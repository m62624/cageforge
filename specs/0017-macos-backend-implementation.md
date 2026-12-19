# Specification 0017: macOS Backend Implementation

Status: implementation contract

## 1. Purpose

`cageforge-macos` is the macOS-native execution backend for Cageforge. It
accepts a backend-bound `PreparedBackendRequest<'_, MacosBackend>` and lowers
the complete effective command, filesystem, network, environment, stdio, and
timeout contract into an OS-enforced Seatbelt boundary.

The backend is a reusable library object. Every `spawn` creates a separate
Seatbelt policy and process boundary for one command and its descendants.
Several calls may run concurrently with different effective policies; no
mutable global policy or shared authorization table may make one instance
inherit another instance's rules.

The implementation is independently authored in Cageforge. The frozen Codex
checkout is a behavioral reference only; no Codex source or product protocol
is copied into this crate.

The separate runtime mapping contract is defined in
[Specification 0024](0024-macos-executable-runtime-roots.md).

## 2. Platform and dependency boundary

The native backend and child directly implement `Sandbox` and `SandboxChild`
from `cageforge-backend-api`. Dynamic launch delegates to these implementations
without replacing Seatbelt lowering or child/recovery ownership. The upstream
manager/spawn correspondence for shared dispatch is recorded in Specification
0011.

The native implementation and native integration tests use the exact guard:

```rust
#[cfg(target_os = "macos")]
```

The crate remains a workspace member and cross-target build surface on other
hosts, but it must not report a successful macOS sandbox there. A non-macOS
caller receives an explicit unsupported-platform result from the facade rather
than silently launching an ordinary process.

The crate may depend on `cageforge-backend-api`, `cageforge-command`,
`cageforge-network-proxy`, `cageforge-path`, `cageforge-policy`, and
`cageforge-policy-compose`, plus focused macOS/standard-library bindings. It
must not depend on Codex crates, PTY or agent protocols, telemetry, or
product-specific process state.

## 3. Frozen upstream correspondence

The behavior review is against commit
`c6058ccaa91ab17159cf805bf4d6d4edd87fe5fc` recorded in `UPSTREAM.md`:

| Codex area | Behavior reviewed | Cageforge decision |
| --- | --- | --- |
| `codex-rs/sandboxing/src/seatbelt.rs` | Seatbelt command construction, closed-by-default policy, filesystem scopes, protected paths, glob denials, Unix sockets, and proxy-port rules | Independently reimplemented against `EffectiveSandbox`; no Codex command/profile types are exposed |
| `codex-rs/sandboxing/src/seatbelt_base_policy.sbpl` | Required loader, process, device, preference, IPC, and system-service allowances | Re-authored as Cageforge policy text and reviewed for the supported command contract |
| `codex-rs/sandboxing/src/seatbelt_network_policy.sbpl` | Minimal network service allowances needed by macOS clients | Re-authored and composed only with the selected effective network mode |
| `codex-rs/sandboxing/src/restricted_read_only_platform_defaults.sbpl` | Minimal system/framework visibility for restricted commands | Re-authored as Cageforge's fixed read-only runtime policy; it is never used to grant workspace access |
| `codex-rs/sandboxing/src/manager.rs` and `src/spawn.rs` | Platform selection and process handoff | Replaced by `SandboxBackend`, backend-bound preparation, and `MacosChild`; PTY remains outside the portable API |
| `codex-rs/utils/pty/src/process_group.rs` | macOS process-group member enumeration and per-member fallback after `EPERM` | Replaced for command ownership by an isolated launchd coalition and generation-bound member signalling; group membership alone cannot retain detached descendants |

Every retained behavior must have an allowed and denied black-box test on a
macOS runner. Any Seatbelt rule whose effect cannot be demonstrated on the
supported runner is not advertised as a capability.

## 4. Native enforcement contract

`MacosBackend::new` validates the fixed `/usr/bin/sandbox-exec` executable (or
an explicitly selected absolute executable) before any command launch. The
selected path must be a regular non-symlink file; a symlink is rejected with a
typed error. The backend never searches `PATH` for the enforcement executable.
Each launch
passes a complete closed-by-default profile through `-p`, with policy values
supplied as separate `-D` parameters; untrusted paths are never interpolated
into executable arguments or shell text.

The policy is built from both immutable layers returned by
`PreparedBackendRequest::filesystem_lowering` and
`PreparedBackendRequest::network_lowering`. A backend must not lower only the
requested policy or only the ceiling. Candidate scope intersections are
checked again through the prepared effective decision before they become
Seatbelt allow rules.

The filesystem lowering must:

- reject externally owned filesystem enforcement and unsupported ownership
  combinations with typed errors;
- resolve workspace, root, minimal, temporary, and absolute selectors only
  through the narrowed effective path context;
- apply missing-path `Error` or `Skip` exactly, without silently creating an
  absent target;
- reject NUL, parent traversal, symlink, and unsupported native path forms
  before policy construction;
- enforce read, write, deny, read-only descendant, protected-relative-path,
  and deny-glob rules without widening an effective intersection;
- lower deny globs using both their submitted form and the form obtained by
  canonicalizing an existing static prefix, so a symlink or firmlink alias
  cannot bypass a deny rule;
- preserve the portable glob semantics for component wildcards, recursive
  wildcards, character classes, ranges, and alternates when translating a
  deny pattern into Seatbelt regex; and
- bound glob expansion according to the effective scan-depth requirement and
  fail closed when the requested semantics cannot be represented; and
- keep platform-default reads separate from caller workspace and write
  scopes.

macOS does not enumerate matching glob paths during lowering. Seatbelt applies
the translated deny regex to filesystem operations in the kernel, so the
effective scan-depth value is consumed by the shared capability contract but
does not trigger a userspace directory walk on this backend. A bounded value
therefore cannot widen the deny rule or make it dependent on the current
directory contents.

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

The baseline deliberately does not infer user-installed runtime roots. Python,
Node.js, Rust, Go, Java, and other toolchains may live under different
per-user directories. Such roots must be declared through the ordinary
filesystem read rules and, for non-system Mach-O runtimes, the explicit
`runtime.executable_roots` capability in Specification 0024. A new runtime
denial is added to the fixed baseline only when a native compatibility test
demonstrates that it is common, read-only, and safe to grant to every
restricted command.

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

For network enforcement:

The pathname Unix-socket rules in this section are the macOS realization of
the portable endpoint contract in [Specification 0023](0023-local-ipc-capability.md).
Seatbelt must receive the exact validated endpoint rules; a blanket outbound
allowance is not an acceptable lowering when the effective policy narrows local
IPC.

- disabled networking has no outbound or inbound network allowance;
- unrestricted enabled networking retains direct network behavior only when
  the complete effective policy has no domain, local-address, or Unix-socket
  narrowing requirements. Any local-IPC isolation or pathname allowlist is
  lowered through the per-instance proxy profile so a blanket outbound rule
  cannot bypass the Unix-socket restriction;
- domain rules and local-address restrictions use a per-spawn authenticated
  `cageforge-network-proxy` ingress, and the Seatbelt policy permits only that
  instance's loopback port(s);
- the ingress prepends its private gateway authentication proof and never
  places the proof in the command environment or argv;
- the gateway performs one DNS snapshot and authorizes the exact
  `SocketAddr` immediately before connecting; and
- an offline command may connect to an explicitly allowed pathname Unix socket.
  Like the Codex Seatbelt Unix-socket policy this rule is independent of IP.
  Cageforge emits an exact outbound pathname match and grants no socket bind
  or loopback IP listener for this case;
- pathname Unix-socket allow rules are lowered only when their exact Seatbelt
  semantics are demonstrated. Explicit deny rules in an otherwise allow-all
  socket mode require a separate portable deny capability; macOS does not
  advertise that capability and therefore rejects that combination during
  common preflight. The backend never silently permits all sockets.
  Existing allowed socket paths are canonicalized before they become Seatbelt
  filters, matching the upstream alias-handling boundary; a path that does not
  exist during preflight retains its validated lexical form for a later socket
  creator.

Each proxy ingress and gateway owns its policy, key, listener, and limits.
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

## 5. Process and lifecycle contract

Process-group membership is not an immutable descendant identity. A successful
cleanup of the original group alone must not be treated as proof that all
descendants exited: `setsid`, `setpgid`, and `posix_spawn` group attributes can
move a descendant out of that group without removing its inherited Seatbelt
policy. Lifecycle verification must exercise all three paths, independently
of filesystem and network inheritance tests.

Any replacement ownership mechanism must retain per-launch membership across
fork, exec, reparenting, and group/session changes. Termination must not target
an unrelated process after PID reuse or affect another sandbox instance.
An enumeration that misses an in-flight fork is not proof of an empty boundary.

For coalition ownership, only the executing helper may interpret a kernel
active-task count of one as completed descendant cleanup: that one task is
itself. External recovery must require zero tasks, including the helper.
Looking up the helper's PID or generation externally is insufficient to
subtract it from a count: process-record lifetime and live-task lifetime are
not the same, and its exit can race the count query. Acquiring a coalition
requires generation-checked helper and application identities and must reject
the application's own shared coalition before signalling anything.

Individual lifecycle signals must bind the PID to its kernel generation before
inspecting membership and preserve that generation through signal delivery.
A second numeric `kill(pid, signal)` after `getpgid` cannot enforce this: the
checked process may exit and the PID may name another process before delivery.
The native regression must reject a mismatched generation for a live, directly
owned fixture PID and also prove successful delivery to its exact generation.
This strengthens the numeric member-signalling fallback in upstream
`utils/pty/src/process_group.rs`; it does not make process-group membership an
immutable boundary or solve reuse of a previously reaped group identifier.
Delivery uses `proc_signal_with_audittoken`, whose kernel implementation holds
the target process reference while comparing its PID version and signalling
it. Its libproc wrapper returns an errno value directly. The backend verifies
the system symbol is available before launching any command; an unavailable
API is a typed construction failure, never a fallback to numeric signalling.

Filesystem or network unrestricted mode must not authorize delegating process
creation to an unsandboxed host service. In particular, a sandboxed
`launchctl submit` must not register a new launchd job, even when its executable
and output paths are otherwise writable and executable. The closed-by-default
process/service boundary follows upstream `seatbelt_base_policy.sbpl`; broad
filesystem grants must not become a general `allow default` rule. Native
verification must include an unsandboxed positive control with the same job
arguments, so an unavailable launchd session cannot masquerade as enforcement.

System provisioning is acceptable only if the native mechanism satisfies this
ownership contract on an ordinary supported macOS installation. Installation
must be an explicit API/CLI operation which performs its own authenticated
administrative elevation, without manual service files, extra entitlements,
or disabling host protections. Normal launches must not prompt for elevation
or execute caller commands with administrative credentials. Status,
verification, and explicit uninstallation must accompany installation;
uninstallation must reject active boundaries and remove only owned resources.
These are admission requirements for a provisioned architecture, not evidence
that installing a privileged helper itself provides descendant containment.

A launchd-owned helper channel must authenticate the originating process from
kernel-supplied message identity, including the PID generation. A claimed PID,
service label, or request field is not authentication. A named Mach service
must belong to the exact registered job; another job must not be able to check
in under that service name. Standard-stream and listener descriptors are
transferred explicitly, not discovered through inherited descriptors or caller
paths. The helper must reject an unrelated client without preventing the
authorized client from using its own channel. Native transport admission
checks precede integration with the launch lifecycle; a successful transport
test alone is not evidence that descendants are contained.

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

The helper must acquire a duplicate of each authorized ingress listener before
allowing a command to start. Abrupt loss of the application process must not
release that port while the command remains alive. Cleanup retains the
reservation until termination is confirmed, then releases it. Native admission
tests must kill an owning application without running its destructors, observe
the helper's reservation during cleanup, and verify eventual port reuse after
the owned process exits. This transport/resource-lifetime check complements,
but does not replace, the detached-descendant ownership tests.

The backend maps `StdioSpec` to explicit inherited, null, or piped standard
streams. The child API owns all pipe endpoints and never uses stdout or stderr
as a control protocol. Setup and launch failures are typed library errors.
Successful lifecycle cleanup closes command-side writers but preserves the
application's piped stdout/stderr readers, so buffered output can still be read
after `wait` returns. Those read endpoints do not retain process or policy
authority and must not postpone enforcement cleanup.

The pre-exec descriptor sweep must reject failed or malformed native snapshots
before launching the command. Apple's `proc_pidinfo` wrapper reports failure
with zero while preserving `errno`; zero is not proof of an empty descriptor
table. Snapshot lengths must contain whole `proc_fdinfo` records. When the
stack snapshot fills, the sweep obtains the native descriptor-table extent
using the null-buffer `PROC_PIDLISTFDS` query, as in upstream
`codex-rs/utils/pty/src/pty.rs::close_inherited_fds_except`. Existing descriptors
may lie above a subsequently lowered `RLIMIT_NOFILE` soft limit; that limit
must not truncate the sweep. Unlike the upstream best-effort helper, Cageforge
returns a startup error if either native query fails. All of this work remains
allocation-free after fork, and the close-on-exec spawn-error pipe stays open
until exec so the caller receives the failure.

Each launch registers an unprivileged user-domain launchd helper, authenticates
its XPC response, and adopts its separate coalition before sending the lowered
Seatbelt command. The helper is a sibling executable selected by native
configuration or an internal dispatch mode embedded in the CLI executable.
This architecture requires neither a privileged installation nor recurring
administrative elevation. Missing helper or native coalition support is a typed
failure, not admission to the older group-only lifecycle.

The helper owns direct-child reaping, an independent deadline, and the ingress
reservation. Its parent-death check uses the application's kernel PID version,
not numeric PID existence alone. The application owns a separate recovery
handle for the same immutable coalition. Before accepting a zero-task count it
must remove the launchd registration, so a remaining Mach service cannot
reactivate a helper after that observation. Removal failure still requires a
termination attempt and retains recovery ownership. Gateway shutdown follows
confirmed coalition termination, never precedes it.

A timeout, explicit kill, drop, launch failure, or application death must
terminate all owned tasks, including descendants that change their group or
session. Bounded cleanup failure transfers ownership to recovery; an
unconfirmed boundary retains its enforcement resources. Successful direct-child
reaping is cached and must not be repeated during cleanup retries. Per-launch
service files must be cleaned after normal and abrupt application termination;
uncertain or replaced filesystem objects must not be recursively removed as
though they were proven owned files.

The command timeout is per prepared command and is distinct from gateway
handshake/relay limits. Backend construction and one command's timeout do not
serialize unrelated instances.

Timeout enforcement must run independently of the caller's `wait`, `try_wait`,
and standard-stream reads. As in upstream `core/src/exec.rs::consume_output`,
the deadline and output consumption are concurrent responsibilities. The
library owns the timer instead of requiring a CLI or async runtime to poll it.
The trusted helper advances that deadline independently of application polling
or output consumption. All helper-side child collection and termination occur
in one lifecycle loop. No delayed numeric process-group signal may target a
reused group identity after the root process has been collected. A failed
helper exchange after launch approval transfers the coalition and gateway to
recovery rather than returning an unowned running command.

## 6. Capabilities

The backend advertises only capabilities implemented and tested on the native
macOS runner. The intended complete set includes command execution, checked
working directories, all standard streams, all timeout modes, restricted and
unrestricted filesystem modes, supported scope/glob/protection families,
disabled and enabled networking, exact resolved-target authorization, and all
portable environment transformations.

External ownership and any unsupported Unix-socket or native path behavior
remain typed unsupported capabilities. Capability declarations are not a
promise that a value can merely be parsed.

## 7. Required tests and CI

Portable tests cover capability declarations, deterministic profile rendering,
both effective lowering layers, path validation, environment application,
stdio, timeout modes, and independent backend identities.

Native macOS black-box tests cover at least:

- a command and all descendants inherit the Seatbelt boundary;
- reads and writes outside effective scopes are denied;
- writable roots retain read-only and protected descendants;
- symlink/path and deny-glob escape attempts fail closed;
- disabled networking blocks direct connections;
- enabled unrestricted networking preserves direct connections;
- restricted networking reaches only exact authorized gateway targets;
- restricted Unix-socket networking rejects an unlisted pathname endpoint;
- an existing Unix-socket symlink alias is lowered to its canonical target;
- a gateway ingress port remains unavailable until confirmed runtime cleanup;
- separate simultaneous instances retain separate policies and gateway keys;
- unrelated inherited file descriptors do not cross the launch boundary;
- timeout, explicit kill, drop, and parent death terminate the complete coalition;
- a reaped group leader cannot leave a running descendant and cleanup does not
  target a reused numeric process-group ID;
- recovery of a previously reaped leader never calls `waitpid` on that child
  again;
- every expected setup, policy, launch, and lifecycle failure is typed; and
- every enabled feature combination passes formatting, Clippy, tests, and
  documentation checks.

The common-component jobs must not replace this native test. The dedicated
`macOS sandbox` job runs once on the standard `macos-latest` runner and is selected
on `main`, when the macOS crate or its transitive dependencies change in a PR,
or when the maintainer adds `sandbox-macos`.

## 8. Current upstream parity audit

On 2026-09-16, the macOS boundary was compared with the externally maintained
Codex checkout at commit
`50d77959bf927293c4b5ddcca81d05331ae582ea`. The frozen baseline in
`UPSTREAM.md` remains unchanged; this comparison is an audit of newer
security behavior, not an automatic baseline advance.

The audit retained and adapted three relevant Seatbelt invariants:

- user-preference IPC is available only to an unrestricted filesystem policy,
  because it can expose data outside the declared filesystem roots;
- a writable directory root cannot itself be renamed or replaced; and
- directories containing protected, read-only, or deny-glob descendants cannot
  be renamed out of the path where their restrictions apply.

The matching black-box macOS tests exercise these cases through the Cageforge
`MacosBackend` API. Existing Cageforge differences remain deliberate: the
portable glob grammar treats backslashes as ordinary path characters, and
Linux WSLg masking and Codex-managed proxy features are outside this backend's
public contract.

## 9. Release boundary

The crate is Apache-2.0 Cageforge-authored code with no bundled third-party
source. Its public README describes the reusable library API and one-spawn/
one-boundary model. Exact upstream correspondence and audit history remain in
this specification and `UPSTREAM.md`, not in the README.

## Diagnostic observations

An explicitly traced launch may read Seatbelt denial reports from the current
user's unified log. Each traced profile uses an independent opaque message
on its deny rules, inherited by descendants. Only matching native reports
produce file or network observations. Observation does not grant access.
The same events feed the live sink and the bounded final report. Delivery
and target visibility depend on macOS. Failure to read the stream is reported
without changing the workload's exit status or standard streams.
