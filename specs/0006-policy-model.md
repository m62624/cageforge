# Specification 0006: Cageforge Policy Model

A `SandboxPolicy` describes filesystem and network access. The request and
each owner can supply separate policies. [Composition](0010-policy-composition.md)
applies every mandatory limit before the backend prepares a command.

- Keep denials and protected paths effective across normalization.
- Evaluate the network mode, domain, port and local address rules together.
- Report external ownership separately. The native layer must establish enforcement.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-policy/filesystem.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy/src/filesystem.rs) | Filesystem decisions |
| [`cageforge-policy/network/domain.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy/src/network/domain.rs) | Host and port parsing |
| [`cageforge-policy/network.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy/src/network.rs) | Rules and resolved targets |
| [`cageforge-policy/local_ipc.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy/src/local_ipc.rs) | Local endpoints and pipe modes |
| [`cageforge-policy/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy/src/error.rs) | Policy construction and evaluation failures |

## Checking access

Check the selected profile before you approve a command. Include the
program, its runtime files and the directories it must use. Grant write
access only where it must change files. A deny rule takes priority over
an allow rule. A restricted profile protects `.git` from writes by default.

Check network destinations and ports separately from local IPC. Turning
off IP networking alone does not determine which local services a command
can reach.

### Read access and execution

`Access::Read` (`--read` in the CLI) permits reads without granting writes.
Whether a command can also run a native binary from that directory depends
on the backend. Existing OS restrictions still apply.

| Backend | Read files with `--read` | Run native binaries with `--read` alone |
| --- | --- | --- |
| Linux | Yes | Yes, if the file has execute permission and the mount allows execution. A read-only mount does not imply `noexec`. |
| Windows ACL | Yes | Yes. The ACL grants both read and execute permissions. |
| Windows MXC | Yes | Yes, if the current user can execute the file. MXC preserves existing NTFS permissions. |
| macOS | Yes | Only within the system runtime. Other binaries also need an [executable root](0024-macos-executable-runtime-roots.md#loading-programs). |

For example, on macOS, `--read /opt/sdk --executable-root /opt/sdk` lets a
command read the SDK and load native code from it. If the command already
has read access, only the second flag is needed.

An allowed interpreter can still run a script it can read. For example,
`python3 script.py` reads the script as data. The interpreter and its
children remain subject to the sandbox policy.

## Public model

The public policy types include:

- `Access` for declaring a rule with `Read`, `ReadWrite` or `Deny`.
- `FilesystemDecision` for reporting `Read`, `Write`, `Deny` or `ExternallyEnforced`.
- `PathSelector`: native absolute paths, workspace-relative paths, and
  platform-defined scopes for minimal runtime files, the platform temporary
  directory, and `/tmp`;
- `PathPattern` and `PathResolutionContext` for validated globs, runtime path
  expansion, and the absolute directory used to resolve or validate command
  cwd;
- `FilesystemRule`, `FilesystemTarget`, `FilesystemMode`,
  `MissingPathBehavior`, and `FilesystemPolicy`;
- `DomainRule`, `DomainAccess`, `DomainMode`, `UnixSocketRule`,
  `UnixSocketMode`, `NetworkMode`, `LocalNetworkAccess`, and `NetworkPolicy`;
- `LocalIpcEndpoint::UnixSocket(AbsolutePath)` for pathname sockets on Linux and macOS;
- `WindowsNamedPipeMode` for command-wide pipe policy on Windows;
- `SandboxPolicy`, which combines filesystem and network policy.

The crate provides built-in constructors named `read_only`, `workspace`, and
`full_access`; `NetworkPolicy` also provides the explicit `unrestricted` network
preset. These are Cageforge concepts, not Codex compatibility aliases. Named
TOML profiles resolve to the same policy types.

Restricted filesystem policies also carry protected metadata paths by default.
The initial default is the relative path `.git`, applied below every writable
scope. Callers may add more relative protected paths through an additive API,
and an explicitly named `dangerously_allow_git_write` operation can request
removal of the default. A later policy composer or backend may reject that
dangerous request.

## Security invariants

- Workspace-relative selectors cannot contain NUL characters, parent traversal,
  or become absolute.
- Absolute selectors and concrete access lookups reject NUL characters and
  parent traversal. They are validated lexically without filesystem access or
  symlink resolution; native backends must enforce the same boundary when
  resolving filesystem objects.
- Filesystem access is recursive. Any matching deny rule wins; among read/write
  rules the most-specific resolved target wins. Exact profile overrides and
  capability intersection are separate operations; an inherited policy must
  not accidentally widen a granted capability.
- Specificity counts logical path components, excluding the native root or
  drive prefix. This lets a workspace-relative deny glob such as
  `Secrets/**` override the writable workspace-root rule it narrows.
- For a local filesystem decision, `Deny` takes precedence over `Read`,
  and `Read` over `Write`. A child may override an inherited allow
  for the same canonical target. Neither that override nor a later
  approval can remove a mandatory denial or override an owner limit.
- Glob patterns support component wildcards, recursive `**` matching, and
  `globset`-compatible character classes, ranges, negative classes, and
  alternates. They reject parent traversal and malformed syntax and carry an
  explicit scan depth for backend expansion.
- Writable rules may carry read-only subpath carve-outs, and concrete targets
  may explicitly request skip-on-missing behavior.
- `.git` is protected as read-only below every writable scope in a restricted
  policy by default. Additional protected relative paths are additive and are
  evaluated after ordinary rules, so a later write rule cannot bypass them.
  The library exposes only the explicitly named
  `dangerously_allow_git_write` opt-out; a later composer or backend may still
  reject it. Protection means that the path remains readable but is not
  writable.
- Protected relative paths must be non-empty, relative, free of NUL and parent
  traversal components, and matched as path components (`.git` must not match
  `.gitignore`). Native backends must also prevent symlink-based escapes.
- Concrete path matching follows host filesystem conventions: POSIX path
  components and glob segments are case-sensitive, while Windows components,
  drive prefixes, and glob segments are case-insensitive. Protected metadata
  uses the same native comparison rules. Supported Windows drive and UNC
  verbatim/device aliases share one identity, and malformed UTF-16 does not
  collapse through lossy conversion. Symlink resolution remains a native
  backend responsibility.
- Unrestricted and externally enforced filesystem policies cannot carry local
  filesystem rules. Restriction-only builders reject those combinations at
  construction time.
- Host matching folds case and removes trailing dots. A bare host covers all
  destination ports. A suffix selects one port (`localhost:8080`) or an
  inclusive range (`localhost:9000-9010`). Use multiple rules for a list.
  IPv6 uses brackets with a qualifier, for example `[::1]:443`. Ports are
  unsigned 16-bit decimal numbers. Empty, reversed and out-of-range intervals
  are invalid. The canonical rule identity includes the interval.
- For an actual connection, domain matching and the exact-address check both
  use the destination port. For a host-only policy query, a qualified allow
  cannot grant access and a matching qualified deny takes precedence.
- Domain patterns support `*`, `?`, character classes, ranges, and negative
  classes within labels, including mid-label patterns such as
  `region*.example.com`; the `*.` and `**.` prefixes retain their explicit
  subdomain-only and apex-plus-subdomains semantics.
- Domain glob matchers are compiled when `DomainRule` is constructed rather
  than during each lookup. The stored matcher is an implementation detail;
  public equality and serialization identity remain the normalized pattern and
  access decision.
- `*.example.com` matches subdomains but not the apex; `**.example.com`
  matches the apex and subdomains.
- Deny wins when multiple matching domain rules apply.
- `NetworkLimits` bounds payload bytes and concurrent proxy connections
  independently of destination rules. A limit grants no reachability.
  External policies cannot carry limits. See [session budgets](0025-dynamic-permission-escalation.md#session-network-limits).
- Domain and Unix-socket defaults are explicit: disabled, enabled, or
  restricted allowlist; backends never infer a default from rule presence.
- Linux and macOS support explicit absolute Unix-socket paths. On Windows,
  `WindowsNamedPipeMode` selects the policy for all local named pipes. Windows
  profile resolution rejects an explicit `named_pipes` field, including an empty
  list. See the [local IPC contract](0023-local-ipc-capability.md).
- Resolved domain targets use `LocalNetworkAccess::Deny` by default. Backends
  pass all DNS results to the typed resolved-target query; empty resolution and
  any non-public result are denied for ordinary hostnames even when the
  hostname is explicitly allowlisted, preventing DNS rebinding. An IP literal
  does not require DNS results, so an empty result is valid for the literal
  itself; non-public literals still require an exact IP rule or
  `LocalNetworkAccess::Allow`. An exact `localhost` rule permits only loopback
  among non-public addresses. Broader private, link-local, reserved, or other
  special-purpose non-global access requires `LocalNetworkAccess::Allow`. The
  policy crate never performs DNS or connection I/O.
- Disabled network mode always denies even when inert rules are retained for
  inspection. External network policy cannot carry local domain or socket
  rules; its rule builders reject the combination at construction time.
- `NetworkPolicy::decision_for_domain` and
  `NetworkPolicy::decision_for_unix_socket` return typed `Allow`, `Deny`, or
  `ExternallyEnforced` results. The public API does not expose boolean
  authorization helpers, so callers cannot accidentally collapse local denial
  and externally enforced policy into the same `bool` result. Backends must
  handle the typed decision explicitly and use `authorize_connection` for
  actual network authorization.
- A network backend must use `authorize_connection`; it is the only network
  API that can return an `AuthorizedSocketAddr` bound to the resolution
  snapshot and exact connected address.
- An unrestricted filesystem policy adds no local filesystem restriction.
  Other layers still apply. External enforcement requires matching external
  ownership throughout the composition and proof of enforcement from the host.
- The policy crate never silently broadens an effective policy. Requested
  profile resolution and effective capability composition remain separate.

The comparison against the current Codex sandbox crates and the intentionally
deferred semantics are recorded in `specs/0007-codex-policy-audit.md`.

## Native enforcement boundary

Portable filesystem evaluation is lexical. It does not resolve symlinks or
Windows junction/reparse points and cannot close mount or TOCTOU races. Native
backends must apply OS-level enforcement and safe file-opening rules instead of
treating `access_for_path` as sufficient authorization.

Network host evaluation has the same boundary. `decision_for_domain` is a
declarative policy query, not a connection authorization. Backends use
`ResolvedNetworkTarget`, check all resolution results, and verify the exact
connected `SocketAddr` immediately before connecting.

Restricted policies protect `.git` below writable scopes by default. Additional
protected paths are generic. `dangerously_allow_git_write` is a trusted opt-in
that a stricter ceiling or backend may reject.

A batch matcher may reject a candidate whose final normal component cannot
match the final component matcher. A terminal recursive wildcard can consume
zero components and always passes this filter. Missing basenames use the
complete matcher. Candidates use the same native normalization, lossy string
conversion and case folding as an individual match. Every survivor still
requires the complete pattern and runtime context.
