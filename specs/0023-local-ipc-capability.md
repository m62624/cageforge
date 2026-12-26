# Specification 0023: Portable Local IPC Capability

`LocalIpcEndpoint::UnixSocket` identifies an absolute pathname socket. Windows uses a command-wide named-pipe policy.

- Keep local IPC separate from IP networking.
- Authorize exact pathname endpoints on Linux and macOS. Offline Linux grants require Landlock ABI 9.
- Reject arbitrary commands in strict Windows mode. Only the owner may opt into `os_policy`.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-policy/local_ipc.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy/src/local_ipc.rs) | Endpoint validation |
| [`cageforge-linux/hardening/offline_ipc.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/src/hardening/offline_ipc.rs) | Offline Linux grants |
| [`cageforge-macos/seatbelt.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/seatbelt.rs) | Pathname rules |
| [`cageforge-windows/local_ipc.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/local_ipc.rs) | Windows capability check |

See the [platform configuration](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/local-ipc-platforms.toml).
The native implementations use [Linux socket controls](https://github.com/m62624/cageforge/blob/main/specs/0014-linux-backend-implementation.md), [Seatbelt](https://github.com/m62624/cageforge/blob/main/specs/0017-macos-backend-implementation.md)
and [Windows token and ACL checks](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md). The OS contracts for
[Unix sockets](https://man7.org/linux/man-pages/man7/unix.7.html) and [named-pipe security descriptors](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights) differ.

See [Windows backend compatibility](https://github.com/m62624/cageforge/blob/main/specs/0016-windows-backend-implementation.md#windows-backend-compatibility) for private temp, network modes and IPC.

## Linux sockets

For local services, name the exact absolute Unix socket path in your
profile. An offline profile with socket grants needs Landlock ABI 9 or
later with pathname socket enforcement. `doctor` probes this specific right.
If it is unavailable, offline commands without socket grants can still run.
A request for a socket grant fails before launch. Use a compatible kernel
for that profile. Do not enable network access as a workaround.

## macOS sockets

For local services, name the exact absolute Unix socket path in your
profile. Seatbelt checks the pathname. Access to the containing directory
alone does not authorize a socket connection.

## Windows pipes

With built-in profiles, `--windows-os-pipes` explicitly delegates named pipes
to the Windows token and pipe ACLs. Strict mode remains the default. A
networked command also needs `--windows-os-sockets` to delegate pathname
sockets to Windows. The latter option requires `--net`. Neither option
can change a file-based profile.

The default `strict` mode blocks launch when the host cannot isolate
named pipes. Only the policy owner can select
`windows_named_pipe_mode = "os_policy"`. That mode permits any pipe the
sandbox token can open under Windows permissions. It cannot enforce a
list of approved pipe names. Disabling IP networking does not close pipes.

## Windows command policy

The owner selects `windows_named_pipe_mode` for a Windows native command.
The canonical values are `strict` and `os_policy`. Omitting the setting selects
`strict`, including for existing profiles and commands with no network rules.

| Mode | Required behavior for the program and its descendants |
| --- | --- |
| `strict` | Requires isolation from all user-created local named pipes. Enforce this for read, write and duplex access from the first instruction of untrusted code. The Windows backend returns a typed unsupported error before spawn whenever it cannot enforce this contract for an arbitrary executable. |
| `os_policy` | Windows evaluates local named-pipe access using the sandbox process token and the pipe's existing security descriptor. A program may open an unlisted local pipe when Windows permits it. Opening a particular pipe is never guaranteed. Cageforge grants no extra Windows rights and does not edit pipe ACLs for this mode. |

When resolving a TOML profile for Windows, reject an explicit
`local_ipc.named_pipes` field after inheritance and overlay selection,
including an empty list. Report the unsupported field and the two mode
choices. Other targets can load the same document and resolve their own
overlays. The Rust API exposes the mode as the only Windows pipe setting.

Use the Windows platform overlay in an owner-controlled profile:

```toml
[profiles.tool.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
```

Use `os_policy` only on an explicit owner request allowed by all mandatory
ceilings. A mandatory strict boundary wins. Refuse a conflicting request
before spawn. A guest, template or retry cannot relax a mandatory policy.
Reject unknown
values. Selecting a Windows overlay leaves Unix-socket policy on other OSes
intact. An explicitly selected Windows mode on a non-Windows native request is
unsupported. Keep network, filesystem, process tree, approval, standard
streams and runner authentication subject to their respective contracts.
In particular, disabling TCP networking does not close local named pipes.

Rust exposes the typed `WindowsNamedPipeMode::{Strict, OsPolicy}` on the
Windows local-IPC policy. Its text and configuration values are identical to
those used by the CLI, Python and Java/Kotlin. Bindings loading a profile use
the same parser; any typed binding accessor round-trips the canonical value.
The CLI uses its existing `run --config ... --profile ...` command. Never
switch modes after a failed launch or silently discard an endpoint rule.

Preserve the existing `UnsupportedCapability(NetworkWindowsNamedPipeRules)`
classification and detailed code `windows_unsupported_capability`. The
portable diagnostic category is `unsupported`. For an unenforceable strict
policy on Windows report the following message:

> Strict Windows named-pipe isolation is unavailable for this command.

All adapters give the same conditional hint:

> If owner policy permits, explicitly set `windows_named_pipe_mode = "os_policy"` in the owner-controlled Windows profile.

The Rust error display, CLI human output and binding exceptions expose the
message and applicable hint. Structured diagnostics, including CLI JSON, carry
the same code, category, message and hint. Other unsupported capabilities keep
their own diagnostics. Configuration validation and owner denial retain their
own classifications. No confirmation dialog or diagnostic grants authority.

## Validation

The policy layer rejects empty values, NULs, relative or parent-traversing Unix
paths, and duplicate Unix endpoints. Invalid values fail before
composition or process creation.

## Native enforcement

Linux and macOS lower Unix-socket endpoints through their existing native
enforcement paths. Their existing closed-by-default and exact pathname rules
remain authoritative; the new typed model is an additional common entry point
to those paths.

The Windows backend must reject strict arbitrary-command launches until its native boundary enforces the complete strict contract. A trusted worker that restricts itself establishes no such guarantee for an arbitrary child. A POSIX Unix-socket endpoint on Windows remains unsupported.

## Foreign-language contract

Rust, Python, and Java expose the same endpoint kinds, endpoint values,
configuration behavior, and structured error categories. Python exposes frozen
`LocalIpcEndpoint` values with a `kind` and validated `value`; Kotlin exposes
the corresponding sealed `UnixSocket` type. The
ordinary network-capability list remains available for generic network rules,
but LocalIpc consumers do not need to parse transport-prefixed strings.
FFI boundaries must not return raw error strings, cross-language panics, or
platform-specific path hacks. Python stubs and Java API documentation are
generated/updated with the corresponding binding changes.
