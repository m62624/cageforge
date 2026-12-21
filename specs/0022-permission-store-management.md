# Specification 0022: Persistent Grant Management

The host-owned permission store supports lookup, bounded inspection and revocation of persistent grants.

- Bind each grant to the complete request and target.
- Require an absolute host-owned store path. Validate the latest document under lock.
- Revoke future approvals without changing an active sandbox.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-permissions/lib.rs`](../crates/cageforge-permissions/src/lib.rs) | Identity and grants |
| [`cageforge-permissions/store.rs`](../crates/cageforge-permissions/src/store.rs) | Persistence, pagination and revocation |
| [`cageforge-permissions/owner_directory/mod.rs`](../crates/cageforge-permissions/src/owner_directory/mod.rs) | Directory checks |
| [`cageforge-permissions/error.rs`](../crates/cageforge-permissions/src/error.rs) | Grant, store and owner directory failures |

## Stable identities

`PermissionRequest::grant_id()` is the SHA-256 digest of the canonical complete
request. It is rendered as lowercase hexadecimal. A changed tool identity,
version, manifest/config digest, target, architecture, or capability set
therefore selects a different grant. Random and sequential identifiers are not
used.

`GrantSummary` exposes only the safe audit metadata needed to identify a grant:
ID, tool identity, platform, architecture, scope, issuance, and expiration. It
does not expose approved capabilities, credentials, tokens, or authentication
material.

## Using grants in an application

Keep the profile bytes and runtime context that you reviewed. Check the
final program and its arguments before you approve a request. A grant for
a program does not restrict its arguments.

| Host | Get the request | Issue a persistent grant after approval |
| --- | --- | --- |
| Rust | `PreflightPlan::request` after `plan.preflight(identity.clone())` | `GrantAuthority::approve_with` with `PermissionScope::Persistent` |
| Python | `Cageforge.permission_request` | `PermissionApprover().approve(request, scope="persistent")` |
| Java or Kotlin | `Cageforge.permissionRequest` | Call `approve(request, "persistent")` on a `PermissionApprover` instance |

Open `PermissionStore` at an absolute path outside the writable workspace.
Call `get(request)`. If no valid grant exists, ask the owner or stop.
Save only an explicitly persistent decision with `put(grant, request)`.
Keep session grants in memory.

In Rust, pass the same identity and the grant to
`plan.into_authorized(Some((identity, grant)))`. In Python or on the JVM,
pass the request and grant to `from_toml` or `fromToml` with the same input.
For extra access after launch, follow the [relaunch procedure](0025-dynamic-permission-escalation.md#binding-contract).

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
