# Specification 0005: Shared Path and Network Target Semantics

Use a lexical path key to compare declarations without touching the
filesystem. Use a resolved target to carry one DNS result set to the
connection. The [native backend](0012-native-backend-safety-contract.md)
must still check the object or address it actually uses.

- Validate paths before normalization. Preserve native encodings.
- Use the same key for containment, duplicate detection and lookup.
- Check the selected socket address immediately before use. Do not resolve the name again.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-path/native.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-path/src/native.rs) | Host-specific path identity |
| [`cageforge-policy/path.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy/src/path.rs) | Selectors and patterns |
| [`cageforge-policy/network.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy/src/network.rs) | Address authorization |
| [`cageforge-network-proxy/connect.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-network-proxy/src/connect.rs) | Connection handoff |
| [`cageforge-path/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-path/src/error.rs) | Invalid lexical paths |

## Shared path contract

`cageforge-path` owns:

- component-aware `is_within` checks;
- complete-path `paths_equal` checks;
- platform-aware component and string comparisons;
- lexical `contains_parent_traversal` validation.

`is_within` itself fails closed when either operand contains parent traversal;
callers do not have to rely on a separate validation call to prevent a lexical
escape from satisfying prefix containment. An empty or `.` relative root may
contain relative descendants but never an absolute or drive-qualified path.
The frozen Codex baseline recorded in [UPSTREAM.md](https://github.com/m62624/cageforge/blob/main/UPSTREAM.md) commonly
pairs ordinary path-prefix operations with validation or canonicalization at
its call sites; Cageforge places this invariant in the reusable shared helper.

On POSIX targets comparisons are case-sensitive. On Windows they are
case-insensitive, including drive-prefix and component comparisons. Supported
drive and UNC verbatim/device aliases share one lexical key, while malformed
UTF-16 remains distinct. The helpers never use filesystem I/O,
canonicalization, or symlink resolution. A backend
must perform those operations when it prepares a native enforcement boundary.

Cageforge may build a Windows lexical key directly from a verbatim drive
path, keeping the conversion inside the shared helper. This
requires the same component boundaries, order and case folding as full
lexical normalization. Ambiguous components and ill-formed UTF-16 retain
the general conversion. A lexical match never establishes file identity.

The shared helpers are used by policy filesystem matching, Unix-socket rules,
command working-directory validation, config rule merging, policy-composition
workspace ceilings, and upstream-review path validation. This keeps a path
that is equal or inside another path under the same native semantics in every
layer.

Portable configuration adds an explicit target dialect to this contract.
`NativePathKey` remains the identity for values being evaluated by the
compiling native backend. `PathDialect` and `PlatformPathKey` are used when a
configuration parser reads or merges a platform overlay for another target.
They validate POSIX or Windows path text without consulting the host
`std::path` interpretation, including Windows drive, UNC, separator, case,
and supported device-alias rules. `contains_parent_traversal_text` applies the
same explicit dialect to lexical string validation. These helpers perform no
filesystem I/O and do not make an off-host policy executable; the selected
native backend still owns policy construction and filesystem enforcement.

`PathSelector` delegates its equality, hashing, and ordering identity to the
same native component rules. Config profile inheritance applies those rules to
filesystem paths. Equivalent spellings of a path use one key.
A child cannot replace an inherited deny with a grant.

`PathPattern` follows the same contract for its public `Eq`, `Hash`, and `Ord`
implementations. Its absolute/workspace root kind, native prefix, and path
components form the collection identity; the original pattern text remains
available through `as_str()` for diagnostics and serialization. This prevents a
Windows case variant from becoming a second policy key while preserving the
declared spelling at the API boundary.

Adapters that resolve a workspace or runtime declaration use
`resolve_lexical_path` rather than repeating the empty, NUL, parent-traversal,
join, and current-directory normalization sequence. It remains lexical: the
filesystem and native backend still own canonicalization, symlink, reparse,
mount, and TOCTOU checks.

Path-pattern matching applies the same native fold to the glob and candidate
components before invoking `globset`. This is intentional: `globset`'s
byte-oriented case-insensitive regex mode is not sufficient for non-ASCII
Windows names, and using it directly would let matching disagree with the
`PathPattern` collection identity.

`UnixSocketRule` follows the same native identity for its path when implementing
`Eq` and `Hash`. This keeps public socket-rule collections consistent with
`NetworkPolicy::normalized` and Unix-socket matching. A socket rule matches one
exact native path; it is not an implicit directory-prefix grant. Windows case
variants are one identity, while POSIX case variants remain distinct. The
public `path()` accessor continues to expose the original spelling.

## Resolved network target contract

Domain rules alone cannot prevent a hostname from resolving to loopback,
private, link-local, multicast, or other non-public addresses. The portable
network model therefore exposes `LocalNetworkAccess` and the resolved-target
API (`ResolvedNetworkTarget` with `authorize_connection` or `authorize_candidates`). The older
slice-based query remains available for inspection, but it does not bind the
result to the exact socket connection performed by a native backend.

Non-public includes special-purpose IPv4 and IPv6 ranges that are not globally
reachable, not only private and loopback scopes. IPv6 classification therefore
also rejects non-global IPv4 destinations embedded in the NAT64 well-known
prefix, the local translation prefix, discard-only and dummy blocks, deprecated
site-local addresses, non-global IETF protocol assignments, benchmarking and
documentation blocks, 6to4, and SRv6 SID space while retaining the registry's
explicitly global exceptions.
For IPv4, `192.0.0.9` and `192.0.0.10` remain globally reachable exceptions
inside the otherwise non-global `192.0.0.0/24` protocol-assignment block, while
the deprecated `192.88.99.0/24` 6to4 relay block remains non-public.

The policy crate does not perform DNS or network I/O. A consuming backend
resolves each name once and passes every result to the target. Failed or
timed-out resolution yields an empty snapshot and a denial.
The default `LocalNetworkAccess::Deny` adds these checks.

- Deny an ordinary name if any answer is non-public, even with an explicit
  allow for that name.
- An exact `localhost` allow permits loopback as the only non-public answer.
- A non-public IP literal needs an exact allow or a
  [qualifying private prefix](0006-policy-model.md#local-addresses) for
  that port. This exception applies only to literal destinations.

`LocalNetworkAccess::Allow` leaves ordinary destination rules in force.
Check IPv4-mapped IPv6 addresses against the embedded IPv4 address for
denials and locality. Preserve the original address family for grants
and for the socket. A [CIDR deny](0006-policy-model.md#names-and-denied-addresses)
on any DNS answer blocks the whole request on that port even with
`LocalNetworkAccess::Allow`.

[Policy composition](0010-policy-composition.md) checks the request and every
owner limit against the same complete address set. A denial in any layer
blocks the target. The composer does not resolve DNS, select a proxy or
implement firewall rules.

This boundary captures the portable safety decision while leaving DNS
configuration, resolver choice, connection races, socket enforcement, and
platform capability errors to the native network backend.

## Configuration

`cageforge-config` maps the TOML field
`[profiles.<name>.network].local_network_access` to this typed policy value.
The field defaults to `deny`. Profile inheritance treats it as a scalar
child override. A profile that selects `allow` still needs permission from
each applicable [owner limit](0009-config-model.md#owner-limits). An owner
that limits only local IPC leaves the IP policy unchanged.

## Responsibility boundaries

`globset` belongs to `cageforge-policy`, not to `cageforge-path`. A glob is
interpreted there as a filesystem or domain policy rule with access modes,
deny precedence, and portability restrictions. `cageforge-path` owns only
native and explicitly selected target path identity and containment, so it
remains reusable by projects that do not use policy globs.

`cageforge-policy` exposes `ResolvedNetworkTarget` for a normalized host and
one exact resolution snapshot. Use `authorize_connection` for a single
candidate or `authorize_candidates` for an ordered sequence on one port.
The latter checks every result before yielding the first authorization.
Connect only to the returned `AuthorizedSocketAddr` for the current attempt.
Never resolve the name again or substitute a different address.

## Prepared path lookups

Native backends may index validated absolute paths by component key. Exact
matches, strict ancestors and subtree ranges use the same volume, separator
and case rules as direct comparison. Equal candidate roots retain input order
and nearest-root queries select the last tie. A lookup identifies candidates
only. It cannot replace overlapping policy checks or native object verification.
