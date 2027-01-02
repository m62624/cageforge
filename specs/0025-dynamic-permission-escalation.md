# Specification 0025: Dynamic permission approval

## Approval modes

`disabled` turns off approval prompts and requests for extra access. The sandbox still enforces the file and network rules.

Use `preflight` with `persistence = "launch"` to review each command before it starts. For example, you can review each command an AI agent submits to Cageforge. If you approve a script, its child processes run under the same restrictions. Cageforge does not ask about each child separately.

Assume the program can read the repository, the terminal is interactive and there is no saved grant or `--approve`. Each command is a separate launch. The last row requests access to an additional directory within the owner's limits.

| Command or request | disabled | preflight | on-demand | preflight-and-on-demand |
| --- | --- | --- | --- | --- |
| `ls` | Run | Ask | Run | Ask |
| `cat README.md` | Run | Ask | Run | Ask |
| `git status` | Run | Ask | Run | Ask |
| `--request-read reports` | Reject | Reject | Ask about the addition | Review command and addition together |

“Run” means the command can start without approval. The program can still fail. For example, if a program tries to open a blocked file, the OS denies the operation. Cageforge does not turn that failure into a permission request.

With `preflight-and-on-demand`, review the command and its requested changes
together. Keep the queue in the host. Build the request when the user can
review it. Discard a denied request. Ask again if the request expires.

### Grant access or ask first

If you already intend to allow a connection, set `--net example.org:443`
in the base policy. Preflight may still ask about the command. To start
offline and ask for that destination for one launch, preview both choices.

```sh
cageforge-cli explain --net example.org:443
cageforge-cli explain --approval-mode on-demand --request-net example.org:443
```

With a [trusted file](0009-config-model.md#choosing-a-profile), set
`approval.mode = "on-demand"` in the profile and let the caller propose
`--request-net example.org:443`. The host must control the base policy
and the invocation to enforce a separate owner's limits. A caller who can
replace the file or change the invocation can select different rules.

An initial explicit denial or an [owner limit](#which-permissions-can-change)
blocks the request before review. A ceiling on paths alone still permits
network requests. Set `mode = "disabled"` under `[ceilings.owner.network]`
to prevent them for a profile with `ceiling = "owner"`. Each launch must
also meet the backend's requirements.

`explain` and `check` neither start the program nor issue a grant. On
`run`, `--approve` covers only the base preflight. An addition requires
a decision or a matching [saved grant](0022-permission-store-management.md#cli-grants).
For interactive review the CLI needs terminals on stdin and stderr.
Refusal, missing terminals, end-of-file or expiry stops the launch.
See [CLI approval](0019-cageforge-cli.md#approval) for persistence and deadlines.

## Which permissions can change?

| Control | What it decides |
| --- | --- |
| `SandboxPolicy` | Which files and destinations the program can use, subject to the owner's limits. |
| `PolicyCeiling` | Which limits the host must respect, even when approving more access. |
| `approve()` | Whether the host agrees to this specific request. It returns a grant. |

For example, an AI agent starts offline with `on-demand` approval. It can read
`/project`. The initial policy explicitly denies access to `/secrets`.
The owner sets a ceiling that allows the agent to ask for writes to
`/project`, reads from `/reports` and connections to `github.com:443`.

| What the agent wants to do | Result |
| --- | --- |
| Read `/project` | Already allowed |
| Write to `/project` | Can ask for approval |
| Read `/reports` | Can ask for approval |
| Write to `/reports` | Exceeds the owner's read limit |
| Read `/secrets` | Explicitly denied from the start |
| Read `/other` | Outside the owner's list of paths |
| Connect to `github.com:443` | Can ask for approval |
| Connect to `google.com:443` | Outside the owner's list of destinations |

For a change to the session, Cageforge checks the request before the host
can approve it.

```text
Build the session request
    ├── Initial deny → build() fails
    ├── Above the owner's limit → build() fails
    └── Valid request → host review
        ├── Decline → discard the request
        └── approve() → session.apply(grant) → future commands
```

A ceiling is optional. Omit it to review requests for new paths and
destinations without listing them in advance. Set one to keep those
requests within a fixed list. An initial `Deny` always stands. If you
blocked access later with `apply()`, you can [request it again](#changing-access)
within the same limits.

### Offline profiles and network access

An offline **profile** starts with no IP access. An offline **ceiling**
keeps it that way. A ceiling that lists only paths adds no network limit.

Each column shows whether the host can approve that destination for a
session that starts offline in `on-demand` mode. Assume no other limits or explicit denies.

| Owner ceiling | `github.com:443` | `github.com:80` | `google.com:443` |
| --- | --- | --- | --- |
| None | Yes | Yes | Yes |
| Paths only | Yes | Yes | Yes |
| Only `github.com:443` | Yes | No | No |
| `.offline()` | No | No | No |

An unused grant leaves the session offline. Check that the backend can
enforce the proposed [Proxy route](0013-network-proxy.md) before approval.

In TOML, set `mode = "disabled"` under `[ceilings.owner.network]` to
keep a profile with `ceiling = "owner"` offline. See the
[TOML example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-ceiling.toml)
for a profile that starts offline and can request one destination.
[Multiple ceilings](0010-policy-composition.md#independent-ceilings) all apply.

### Private Linux displays

The owner selects a [private display](0014-linux-backend-implementation.md#private-display-boundary)
with `SandboxBuilder::linux_gui` or `profiles.<name>.platforms.linux.gui.mode`.
Commands can stay offline or use Proxy. Normal approval rules and ceilings
apply to domain and port requests. Direct networking and external local IPC
are rejected before approval.
File grants, explicit denies and ceilings still apply. A failed request
leaves the session unchanged. A successful `apply()` preserves the display mode.

Preflight approval covers a command, its windows and its descendants.
For an enabled display, `review_json()` includes `linux_gui.mode` and
`linux_gui.allowed_protocols`. Choosing `auto` permits Wayland, X11 or both.
Each command gets fresh display resources, including commands in one session.
Approvals contain no display addresses, descriptors or cookies.

`PreflightPlan::new` binds the effective mode to the request. Review
`plan.request().private_display()` when using the low-level API.
Changing the mode requires a new approval. Existing requests without a display
retain their identities and cannot authorize a display.

### Requesting a network range

Use the [network rule syntax](0006-policy-model.md#cidr-network-rules) with
`net`. Omit the port to select all ports or use an inclusive interval, for example
`[fd12:3456::/48]:8000-8099`. Keep wildcard patterns in the initial
policy or a ceiling. The CLI asks for one launch with `--request-net`.

Each request below starts offline with on-demand approval unless the row
specifies a previous change. All addresses use port 443 unless shown.

| Current limit or previous change | Request | Result at build |
| --- | --- | --- |
| No ceiling or a ceiling on paths only | Allow `192.168.0.0/28` | Ready for review |
| Offline ceiling | Allow `192.168.0.0/28` | Reject |
| Owner allows `192.168.0.0/24` | Allow `192.168.0.16/28` | Ready for review |
| Same owner | Allow `192.168.0.0/16` or `192.168.0.0/28:442-443` | Reject the whole request |
| One owner layer allows both halves of `192.168.0.0/24` | Allow that /24 | Ready for review |
| Two layers each allow a different half | Allow that /24 | Reject |
| Initial policy denies one /32 in that /24 | Allow that /24 | Reject |
| A session grant closed `192.168.0.0/28` | Reopen the /28 | Requires fresh approval |
| A session grant closed `192.168.0.0/24` | Reopen `192.168.0.16` | Only that address reopens |

Check the whole address and port range in every owner layer. Rules in one
layer can jointly cover the request. A single forbidden port or address
prevents approval. A broad prefix still respects the local network guard.
With local access disabled, each layer must explicitly allow `localhost`
on the requested ports. A wildcard alone cannot open loopback.
If a text pattern could affect part of a prefix and the overlap cannot be
proved, choose a concrete address or use CIDR rules instead.

A reduction must reach at least one currently allowed destination.
Repeated identical changes count once. Reject conflicting changes on
any overlap. Review `changes()`, `additional()` and `revoked()` for the
parts that actually change. The review JSON also lists the requested
selectors under `network_request`. When reopening part of a temporary
CIDR denial, `dns_reopened` lists addresses that an already permitted
name may reach again. Approval performs no DNS lookup. The proxy checks
all addresses returned for each connection.

## Session network limits

Set `NetworkLimits` to cap total proxy payload and simultaneous connections
across commands. A budget grants no access to destinations. In the
[TOML example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-limits.toml)
the session starts with 100 MiB. The host sets a 1 GiB ceiling.

| Requested total | Decision in on-demand mode |
| --- | --- |
| 500 MiB | The host can approve it. |
| 1 GiB | The host can approve it. |
| 2 GiB | `build()` rejects it before approval. |
| Remove the byte limit | `build()` rejects it before approval. |

Each owner can cap either field independently. The smallest maximum for
each field wins. Without a maximum the host can approve any valid total
or remove that limit. A session request replaces **both** fields. Start
from `session.network_limits()?` to keep one unchanged. Omitting the
whole change keeps both. Review `changes()` for the old and new limits.
`additional()` lists paths and destinations only. Narrowing a request
drops budget increases and keeps reductions.

Use `session.request().network_limits(limits).build()?`, check the
request and approve it for the session. Only `session.apply(grant)?`
changes the totals. A command grant cannot change them. Check
`session.network_usage()?` for bytes admitted so far and connections
currently open. If the session used 80 MiB before the increase to 500 MiB,
420 MiB remain.

- All gateways count against the same session, including commands with
  one-time grants. Going offline and reopening a destination keeps
  the counters. A new session or an independent `OneShot` starts fresh.
- Existing commands keep their launch ceilings. Tightening the session
  limit affects the next payload chunk or connection. Open connections
  keep their slots until they close. Already admitted bytes stay charged.
- Start offline or use Proxy. A session that started with Direct or
  external networking cannot adopt a budget later. Earlier processes
  could still send traffic outside the proxy.
- [Gateway settings](0013-network-proxy.md#session-limits) still apply
  per gateway, request or tunnel. Changing the budget preserves
  timeouts, protocol settings and the relay byte limit.

The [Rust example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/network_limits.rs)
keeps a connection open while the host approves a second slot.

## Review deadlines

The approval mode selects which actions need a decision. Persistence limits
which decisions the host can remember. Scope selects a lifetime for one grant.

| Limit | Clock | Effect |
| --- | --- | --- |
| Approval timeout | From completion of the initial identity snapshot through host review and the identity check in `approve` | Deny a late decision. Time spent in `check` and the host queue counts. Narrowing does not reset the clock. |
| Grant expiry | Absolute Unix seconds | Reject a grant after its deadline, including a delayed launch. |
| Command timeout | Native execution limit | Stop the workload and report a timeout. |
| Wait timeout | One caller's wait | Return control to the caller. The process can continue. |

## Binding contract

Python and JVM bindings must use the [public Rust API](https://docs.rs/cageforge/latest/cageforge/)
for every permission decision. They can adapt names and return types.
They must preserve the target, available scopes, denial and grant lifetime.

1. Build the immutable request. Review the target, command, paths, domains,
   restrictions and scope. Use `narrow` to remove additions before approval.
   Show the revised request again. Keep the executable and explicit denies.
2. The trusted host calls `approve(request, scope)` only after confirmation.
   Use `GrantAuthority` in Rust or `PermissionApprover` in Python and the JVM.
   Pass a typed scope. The library does not ask the user.
3. Apply the grant once. A failed launch also consumes its grant.

| Request | Scope | Result |
| --- | --- | --- |
| `session.request()` with changes | Session | Apply a `SessionGrant` with `session.apply(grant)`. |
| `command.request()` with changes | Launch | Use a `LaunchGrant` with `request.run(grant)` or `request.spawn(grant)`. |
| Command without changes | Launch | Approve this exact preflight once. |
| Session command without changes | Session | Remember this exact preflight in this session. Return a launch grant for the first command. |
| Exact command with or without changes | Persistent | Return a launch grant. The host can [save the decision](0022-permission-store-management.md#using-grants-in-an-application) before launch. |

The profile limits the available scopes. Session and persistent preflight
decisions require a verified executable path. A different argument requires
a new decision. Other scope combinations fail. To change a command request
to a session change, build and review a separate session request.

For a command, `can_remember()` in Rust and Python or `canRemember()` on the
JVM reports whether the executable identity was verified. This check does
not grant access. Read the grant scope before launch with `scope()` in Rust
and Python, `getScope()` in Java or `scope` in Kotlin.

If an absolute program path is missing at review, return
`approval_program_not_found`. If the program disappears or changes after
review, return `approval_target_changed`. Neither case starts a process.

Use `review_json()` in Rust and Python or `getReviewJson()` in Java.
The JSON shows the base policy, additions and proposed access. It omits
environment values and arguments. Review arguments separately. Escape
user-controlled text for the display. Do not log the review.

## Approve one command

Start with the [on-demand profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/permission-on-demand.toml).
Select an existing file outside the project that the policy permits the host to add.
Pass its path as an argument to the reader and as a separate read request.

| Host | Request | After confirmation |
| --- | --- | --- |
| Rust | `session.command(reader).arg(file).request().path(file, Access::Read).build()?` | `request.run(host.approve(&request, PermissionScope::Launch)?)?` |
| Python | `session.command(argv).request().path(file, Access.READ).build()` | `request.run(host.approve(request, PermissionScope.LAUNCH))` |
| JVM | `session.command(argv).request().path(file, Access.READ).build()` | Approve with `PermissionScope.LAUNCH`. Call `request.run(grant)` and close the handles. |

In Python and the JVM, `argv` includes the reader and the file name.
For `run`, select null standard input and two output pipes before review.
For interactive input, select a pipe and call `spawn` with a fresh grant.
Do not change the streams after approval.
To change access for later commands, review a [session request](#changing-access).
See the examples for [Rust](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/permission_session.rs),
[Python](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-python/README.md#approve-a-read)
and [Java or Kotlin](https://github.com/m62624/cageforge/blob/main/crates/bindings/cageforge-java/README.md#approve-access-in-java-or-kotlin).
The [CLI](https://docs.rs/cageforge-cli/latest/cageforge_cli/#manage-approvals) runs one command per invocation.

## Capability scope

Use `path` for one file or directory, `paths` for a collection and `net`
for one host, IP address or CIDR prefix in a compatible network mode. Relative paths use
the fixed sandbox base. Show the resolved paths. Duplicate rules coalesce.
Reject conflicting access, volume roots and any new rule that violates the
host ceiling. Preserve denies, protected paths, IPC limits and system rules.
A [read grant](0006-policy-model.md#read-access-and-execution) can allow a program to run.
It does not add a new IPC address or Direct network access. Never infer
a grant from argv, the working directory or an error.

`reason` is optional. Omit it or pass null in the bindings. Trim spaces.
Omit empty text. Reject control characters, line breaks, direction controls
and more than 160 Unicode characters. Never use the explanation as authority
or include it in a stored key. `with_expiry` (`withExpiry` on the JVM) limits
a command decision to a Unix timestamp in seconds. It cannot extend an
existing deadline or set a time limit on a session change.

## Changing access

Use `path(path, access)` to set Read, ReadWrite or Deny. Use
`net(destination, access)` for Allow or Deny. A destination without a
port covers every port. A host-wide deny revokes access if any port is
allowed across all layers, including grants from wildcards or port ranges.
Reject a repeated deny when no port remains open. A deny for a single port
leaves other ports unchanged. A direct network cannot filter domains.
Show the change to Proxy and check the backend before approval.
Never change the engine.
Use `offline()` to close IP access. A later allow opens only its destination.
Keep local IPC separate.

With on-demand approval, the initial policy determines which requests
can reach the host. The same rules apply to files and network destinations.

| Why is `api.example.org:443` blocked? | Can the host approve access? |
| --- | --- |
| The session started offline or the allowlist omits this port. | Yes, if the owner permits it. Request this endpoint. |
| An earlier `apply` closed this port. | Yes. Request the same endpoint again and apply a fresh grant. |
| The initial profile explicitly denies the host or port. | No. The request fails at `build()`. |
| An owner limit excludes it. | No. The request fails at `build()`. |

Approval alone leaves the port closed. In the [network example](https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/network.rs),
the proxy still returns 403 after `approve`. New commands reach the
service after `apply`. Gateway timeouts and limits stay unchanged.
The selected backend must support the resulting policy. On Windows,
check [Proxy and Unix socket requirements](0016-windows-backend-implementation.md#windows-backend-compatibility).

Review additions and revocations together. A reduction requires on-demand
approval too. A session request must change access or a resource limit. A command without
changes uses preflight. Narrowing can remove additions. It cannot remove
restrictions. Reject conflicting settings for one target in one request.
Keep initial denies, owner limits and nested exclusions. Adding a
readable parent keeps an existing writable child. Reducing a writable
parent to read-only also removes write access below that parent. A later decision
can change a dynamic restriction within those limits. Check the complete
result before issuing a grant. Keep the old version on any failure.

## Security contract

When showing a profile, distinguish requested paths and domains from
effective permissions, the route and network limits after owner restrictions.
For example, an offline ceiling can leave a requested domain visible while
the effective route is offline and the command has no network permission.

Bind each grant to its request and current policy. Check the process identity,
arguments, environment, working directory, backend and approved objects
again before use. Reject foreign, expired and stale decisions. Two concurrent
users of the same grant cannot both succeed. Diagnostic reports omit secrets.

Hash an absolute program in bounded chunks when building a request, checking
it, approving it and admitting the launch. A delayed authorization still
requires a fresh check at launch. Never trust a cached digest across those
calls. Bind native arguments byte for byte. When a program or permission
path cannot be represented in the Unicode permission record, report
`approval_path_encoding` before issuing a grant.

Publish a new session policy only after preparation and a second version
check. A concurrent update or close cancels publication. On failure keep the
previous policy. Give a command with additional access its own boundary.
If private temp is enabled, use a separate directory for that command.
Keep the command under the session's supervision.

A running service and any children it starts later keep their original rights.
This also applies when a grant removes access. A policy change does not undo
previous writes. Other processes can still read data copied to paths they can access.

On Windows ACL, [automatic maintenance](0016-windows-backend-implementation.md#automatic-acl-maintenance)
must keep the session's current policy even when the session is idle.
Protect a new policy before handing it to a command. After `apply` succeeds,
keep the old policy for every process tree that still uses it, including
children started later. A one-time grant needs the same protection until its
tree exits. Cleanup may retire unrelated policies while the session is open.
It must preserve shared permissions and denies used by any live policy.

See [which process starts the next command](0018-cageforge-facade.md#session-lifetime)
for a script that waits during `apply`, or [CLI approval](0019-cageforge-cli.md#approval)
for a single invocation.
