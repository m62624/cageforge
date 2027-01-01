# Specification 0022: Persistent Grant Management

The host-owned permission store supports lookup, bounded inspection and revocation of persistent grants.

- Bind each grant to the complete request and target.
- Require an absolute host-owned store path. Validate the latest document under lock.
- Revoke future approvals without changing an active sandbox.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-permissions/lib.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-permissions/src/lib.rs) | Identity and grants |
| [`cageforge-permissions/store.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-permissions/src/store.rs) | Persistence, pagination and revocation |
| [`cageforge-permissions/owner_directory/mod.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-permissions/src/owner_directory/mod.rs) | Directory checks |
| [`cageforge-permissions/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-permissions/src/error.rs) | Grant, store and owner directory failures |

## Stable identities

`PermissionRequest::grant_id()` is the SHA-256 digest of the canonical complete
request, rendered as lowercase hexadecimal. On macOS, hash the canonical
pair `["macos-read-execute", request]` to distinguish approvals that cover
loading code from earlier read-only decisions. Earlier macOS grants remain
available for listing and revocation. A lookup requires a fresh approval.
Linux and Windows hash the canonical request directly. A changed tool identity,
version, manifest/config digest, target, architecture, or capability set
therefore selects a different grant. Random and sequential identifiers are not
used.

For a [private Linux display](0014-linux-backend-implementation.md#private-display-boundary),
the request includes `private_display` with the value `wayland`, `x11` or
`wayland-or-x11`. A disabled display omits the field and preserves existing
console identities. A console approval cannot authorize a graphical launch.
Changing the allowed protocols requires fresh approval even when the host
supplies the same configuration digest. Display endpoints and cookies stay
out of the request and grant store.

For a [network change](0025-dynamic-permission-escalation.md#requesting-a-network-range)
the facade binds the original and current network rules, the owner limits
and the exact change to the request. Prefixes and port intervals use their
canonical spelling. A saved decision without this context requires fresh
approval for the change. Building a lookup index leaves the identity unchanged.

`GrantSummary` exposes only the safe audit metadata needed to identify a grant:
ID, tool identity, platform, architecture, scope, issuance, and expiration. It
does not expose approved capabilities, credentials, tokens, or authentication
material.

## Using grants in an application

Use the exact launch request for lookup, approval and execution.
Open `PermissionStore` at an absolute path outside the writable sandbox.
Only a profile with `persistence = "persistent"` can save a command decision.

1. Build a request for the final command. Call `store.get(request)`.
2. On a miss, review the program, arguments, rules and scope. Refuse or
   call `approve(request, Persistent)`. Use the typed scope for your language.
3. To save this decision, call `store.put(grant, request)` before launch.
4. Use `request.run(grant)` or `request.spawn(grant)`. Each launch consumes
   its own grant. A later lookup binds a fresh grant to a matching request.

Check the executable, effective policy, host, platform, arguments, environment
and expiry before reuse. Never store raw arguments or environment values.
The explanation and live request ID do not affect a persistent lookup.
Revocation stops future lookups. See [approval scopes](0025-dynamic-permission-escalation.md).

## Storage

The canonical format remains one versioned, owner-protected JSON document.
`PermissionStore::open` requires an absolute host-owned path. The CLI and
language bindings expose the same invariant with platform-native path values
and typed path errors; they do not silently resolve a store relative to an
untrusted or changing working directory.
Opening it validates the schema, canonical grant keys, and repeated request
digests, then indexes records by their digest in a `BTreeMap`. Lookup and
pagination operate on that index; no binary search over raw JSON is used.

For writes and revocation, acquire the OS lock, reread the latest document
and stage the replacement in the same directory. Sync the data before
atomic replacement. A failed replacement drops only its own temporary file.
The existing store remains intact. Release the lock between page calls.

## CLI grants

Use `permissions list` to inspect saved approvals for future launches.
For the rules of a particular command, use `explain`. An empty store
prints a short message on a human terminal and no rows in a pipeline.

Select persistent approval in a profile or use
`--approval-persistence persistent` with inline rules. For a verified
program, `run` can reuse an exact match in the selected store.
To save a new approval across invocations, specify the store explicitly.
Without an explicit path, a new approval lasts for one launch.

Pass the cursor from `permissions list` to
`--cursor` for the next page. If the store changes, restart at the first
page. Use an absolute `--permission-store PATH` to override the current
user's native store.

Use `permissions revoke --id GRANT_ID` to remove one approval. Use
`permissions revoke-all --yes` to clear all saved approvals. Revocation
affects future runs. It does not stop a running process.

### Linux store

The default file is `$XDG_STATE_HOME/cageforge/permissions.json`. If
`XDG_STATE_HOME` is empty or unset, the CLI uses
`$HOME/.local/state/cageforge/permissions.json`.

### macOS store

The default file is
`$HOME/Library/Application Support/cageforge/permissions.json`.
Quote this path if you pass it to a shell.

### Windows store

The default file is `%LOCALAPPDATA%\cageforge\permissions.json`.
In PowerShell, use `$env:LOCALAPPDATA` to find the parent directory.

## Listing and revocation

`GrantPageRequest` requires a non-zero page size bounded by
`GrantPageRequest::MAX_PAGE_SIZE`. `GrantPageCursor` is opaque and contains a
document snapshot digest plus the last returned ID. A changed document makes
the cursor stale and returns `StoreError::ListingSnapshotExpired`.

`revoke(GrantId)` removes exactly one future approval and returns
`RevokeResult`. `revoke_all` is an explicit host operation that retains the
store file. Neither operation changes a grant already held in memory or a
process that has already launched.

Rust, the CLI, Python, and Java expose the same ID, cursor, page, result, and
error semantics. Bindings add only language-native immutable DTOs and stable
exception categories; Rust remains the validation and storage authority.

## Host-owned directories

On Windows, `cageforge_permissions::create_owner_directory` and
`create_owner_file` create one new entry under a trusted parent. They use
the effective user SID as owner, including when the token's default owner
is a group. Only the owner, SYSTEM and built-in Administrators have access.
The parent must already exist. An existing entry causes an error and keeps
its original permissions and contents.

A native embedding can check the directory containing its own control state.
`verify_owner_directory(&File, OwnerDirectoryPolicy)` inspects the open object.
`open_owner_directory(&Path, policy)` accepts an absolute native path with a
trusted parent, rejects parent traversal, opens the final directory without
following a link and returns the verified handle. Both return a typed
`OwnerDirectoryError` on failure. The check describes current permissions.
The caller retains responsibility for ancestors, child permissions, inherited
defaults and subsequent security changes.

`ExclusiveWrite` permits others to read and traverse the directory.
`ExclusiveAccess` requires private access. On Linux the checks use the
effective UID and group/other mode bits, including the POSIX access ACL mask.
macOS also checks extended allow entries and rejects volumes mounted with ownership disabled. On Windows the directory owner must
match the effective token user. The DACL may grant access to the owner,
OWNER RIGHTS, LocalSystem and built-in Administrators. Grants to other trustees
must fit the selected policy. A missing DACL grants unrestricted access.
Reparse-point handles, unrecognized effective ACE types and volumes without
persistent ACLs cannot pass. Checks may conservatively reject a broad allow
entry even when a separate deny entry would narrow it.

Python and JVM bindings provide a path-based check at the time of the call.
Their bindings close the inspected handle before returning.
