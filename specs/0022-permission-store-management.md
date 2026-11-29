# Specification 0022: Persistent Grant Management

Status: draft

## Purpose

The host-owned persistent permission store provides bounded inspection and
addressed revocation without exposing the stored capability payload or
changing an already-running sandbox.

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

## Storage

The canonical format remains one versioned, owner-protected JSON document.
`PermissionStore::open` requires an absolute host-owned path. The CLI and
language bindings expose the same invariant with platform-native path values
and typed path errors; they do not silently resolve a store relative to an
untrusted or changing working directory.
Opening it validates the schema, canonical grant keys, and repeated request
digests, then indexes records by their digest in a `BTreeMap`. Lookup and
pagination operate on that index; no binary search over raw JSON is used.

JSONL is intentionally not the canonical format. An append-only journal would
still require replay, an index, revoke tombstones, partial-tail recovery, and
compaction. If the control-plane store ever becomes large or high-frequency,
`PermissionStore` may gain a transactional backend behind the same API; that
is a separate storage decision.

Writes and revokes acquire the operating-system lock, reread the latest
document, and atomically replace it through a synced temporary file. The
current JSON document is indexed in memory only for the duration of the
operation; the OS lock is the cross-process coordination mechanism. The lock
is never held between page calls, and no userspace retry loop is used.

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
