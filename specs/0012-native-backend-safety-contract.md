# Specification 0012: Native Backend Safety Contract

Check the native requirements for the machine that runs the command.
[Linux](0014-linux-backend-implementation.md#first-run), [macOS](0017-macos-backend-implementation.md#first-run)
and [Windows](0016-windows-backend-implementation.md#first-run) use different
mechanisms. Every backend must enforce the prepared policy when the OS
uses a resource.

- Bind filesystem checks to a stable object. A lexical check alone cannot establish its identity.
- Authorize the resolved address at connect time.
- Reject the request if the OS cannot enforce the constraints.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-linux/backend.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-linux/src/backend.rs) | Linux preparation |
| [`cageforge-macos/backend.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/backend.rs) | macOS preparation |
| [`cageforge-windows/backend.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-windows/src/backend.rs) | Windows preparation |

## Filesystem contract

`FilesystemPolicy::access_for_path` and
`EffectiveFilesystemPolicy::access_for_path` are lexical decisions only. A
backend must not treat `Write` or `Read` from either method as authorization to
call `std::fs::write`, `File::open`, or an equivalent operation directly.

Before handing a path to an operating-system API, the backend must:

1. establish the native enforcement boundary before the restricted process can
   access the filesystem;
2. resolve or constrain symlinks on POSIX systems and junctions/reparse points
   on Windows according to the selected policy;
3. account for mount, bind-mount, drive, and other filesystem-root escapes;
4. use descriptor- or handle-relative operations, or an equivalent OS-native
   mechanism, so validation and use cannot be separated by a TOCTOU race; and
5. return a typed unsupported-capability error when the selected backend cannot
   prove these properties for a requested rule.

The portable layer does not canonicalize paths or inspect the filesystem.
Resolve native objects under the complete [effective policy](0010-policy-composition.md).
A backend may reject a path conservatively. A lexical permission alone
cannot authorize an unrestricted direct host operation.

## Network contract

Select the IP route from the combined network requirements. Disabled
networking requires offline enforcement. Enabled networking requires a
proxy when resolved targets must be checked. Direct access requires that
no layer demand those checks. Local IPC has separate rules. Failure to
establish the required route must fail the launch.

An enabled route with [CIDR rules](0006-policy-model.md#cidr-network-rules)
requires Proxy, even when the only rule comes from a ceiling. Preserve
both the domain rule and resolved target requirements. Check destinations
at the gateway for HTTP, CONNECT and SOCKS5 CONNECT.

For a finite [session budget](0013-network-proxy.md#session-limits),
keep traffic offline or route it through the gateway. Never fall back to
Direct. Pass the effective network policy to each gateway with its meter
intact. All commands in the same session share the counters, even across
policy changes. Native admission limits still apply before gateway entry.

Build one `ResolvedNetworkTarget` from the literal IP or all results of
one DNS lookup. Use `authorize_connection` to check an exact candidate
or `authorize_candidates` to check the complete single-port sequence.
Immediately before each attempt, take its own `AuthorizedSocketAddr`.
Never resolve again or change the checked target. Hostname-only decision
methods serve inspection only.

External enforcement values and `ExternalOwner` identify a caller-declared
boundary only. They do not prove that an OS sandbox, firewall, proxy, or DNS
policy exists. The backend or embedding application must provide that proof
through its own trusted setup and must fail closed when it cannot do so.

## Required verification

Run these tests on each backend's own operating system.

- Block symlink, junction, reparse-point, mount and drive-root escapes.
- Check validation races and safe handle-relative operations.
- Enforce exact resolved addresses and reject DNS rebinding.
- Disconnect a client during a proxy reply. Release the connection slot,
  keep the bytes already charged and admit the next client in that session.
- Return typed errors for unsupported capabilities.
- Compare the direct and wrapped diagnostic for each native error family.
  Preserve the original operation, the cause and independent cleanup failures.
  An adapter can [suggest a recovery step](0026-structured-configuration-diagnostics.md#evidence-and-advice).
  Producing a report must never launch a workload, install helpers or request elevation.

These tests cannot be replaced by portable lexical unit tests.

## Native helper distribution

Treat helper selection as host authority. Reject unknown provenance, wrong
architecture and unsafe paths before execution. A writable manifest next
to an executable cannot authorize it. Pin the checked bytes through handoff.
Never widen the workload's filesystem policy to make a helper accessible.
See the [resource lifecycle](0027-native-helper-distribution.md).
