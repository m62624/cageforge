# Specification 0023: Portable Local IPC Capability

## Status

Active implementation contract.

This is the cross-platform capability contract, not a Windows-only
specification. The native details are recorded in
[Specification 0014](0014-linux-backend-implementation.md),
[Specification 0017](0017-macos-backend-implementation.md), and
[Specification 0016](0016-windows-backend-implementation.md). Those backend
specifications must implement this model without changing its public endpoint
or fail-closed semantics.

## Purpose

`LocalIpcEndpoint` is Cageforge's platform-neutral description of one local
IPC endpoint. It keeps the high-level policy and permission model identical
while allowing each native backend to use its own endpoint primitive.

The public endpoint variants are:

- `UnixSocket(AbsolutePath)` on Linux and macOS;
- `WindowsNamedPipe(NamedPipeName)` on Windows.

A Windows named pipe is never represented as a Unix path and is never silently
converted into TCP loopback.

## Configuration

The following profile selects Unix-socket paths on Linux and macOS. On
Windows the owner explicitly delegates local pipe access to Windows permissions.

```toml
[profiles.tool.platforms.linux.local_ipc]
unix_sockets = ["/run/tool/service.sock"]

[profiles.tool.platforms.macos.local_ipc]
unix_sockets = ["/var/run/tool/service.sock"]

[profiles.tool.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
```

Endpoint declarations are explicit, validated, deduplicated during profile
merge, and immutable after native launch preparation. Unix-socket declarations
enable the local network boundary needed by pathname socket enforcement;
Windows named pipes remain compatible with `network = "disabled"` because they
use a separate local IPC policy, while external access remains
governed by the ordinary network policy.

## Windows command policy

The owner selects `windows_named_pipe_mode` for a Windows native command.
The canonical values are `strict` and `os_policy`. Omitting the setting selects
`strict`, including for existing profiles and commands with no network rules.

| Mode | Required behavior for the program and its descendants |
| --- | --- |
| `strict` | An empty list denies all user-created local named pipes. A nonempty list permits only the reviewed endpoints. Enforce this for read, write and duplex access from the first instruction of untrusted code. The Windows backend returns a typed unsupported error before spawn whenever it cannot enforce this contract for an arbitrary executable. |
| `os_policy` | Windows evaluates local named-pipe access using the sandbox process token and the pipe's existing security descriptor. A program may open an unlisted local pipe when Windows permits it. Opening a particular pipe is never guaranteed. Cageforge grants no extra Windows rights and does not edit pipe ACLs for this mode. |

When resolving a TOML profile for Windows, reject an explicit
`local_ipc.named_pipes` field after inheritance and overlay selection,
including an empty list. Report the unsupported field and the two mode
choices. Other targets can load the same document and resolve their own
overlays. The typed Rust policy model can still express strict endpoints.

Use the Windows platform overlay in an owner-controlled profile:

```toml
[profiles.tool.platforms.windows.local_ipc]
windows_named_pipe_mode = "os_policy"
```

Use `os_policy` only on an explicit owner request allowed by all mandatory
ceilings. A mandatory strict boundary wins. Refuse a conflicting request
before spawn. A guest, template or retry cannot relax a mandatory policy.
Combining `os_policy` with an explicit pipe allowlist or deny rule is invalid:
an exact endpoint promise cannot be represented in that mode. Reject unknown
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
paths, remote named-pipe namespaces, malformed pipe names, duplicate endpoints,
and names exceeding the backend-supported bound. Invalid values fail before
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
the corresponding sealed `UnixSocket` and `WindowsNamedPipe` types. The
ordinary network-capability list remains available for generic network rules,
but LocalIpc consumers do not need to parse transport-prefixed strings.
FFI boundaries must not return raw error strings, cross-language panics, or
platform-specific path hacks. Python stubs and Java API documentation are
generated/updated with the corresponding binding changes.

## Verification

Verify the default, explicit strict mode, empty and exact lists, pre-spawn refusal,
absence of retry, incompatible rules and owner-ceiling precedence. In an
explicit OS-policy launch, compare the child and a descendant against native
Windows access to test-owned permitted and denied pipes. Check all other
requested restrictions independently. A future strict backend must prove
allowed and unlisted sibling outcomes for read, write and duplex from
arbitrary native code and its descendants. Verify diagnostic parity for Rust,
the CLI (human and JSON), Python and Java/Kotlin. Retain Unix-socket coverage.

Every checked-in TOML example is loaded through the Rust configuration API.
The configuration crate checks parsing, and each target-specific native crate
repeats parsing and host-compatible profile resolution in its own integration
tests on the matching Linux, macOS, or Windows runner. The same native test
targets launch the matching `runnable/*/smoke.toml` profile through
`Config` -> `ResolvedProfile` -> policy composition -> the native backend API
and assert the command's output. Native backend tests then exercise the
security enforcement itself; CI does not add a separate CLI runnable-smoke
step. The profiles under `runnable/` remain copyable, platform-specific launch
examples, while the other files intentionally
describe a policy without a command, a placeholder executable, an external
service, or host paths that must not be created by CI.
