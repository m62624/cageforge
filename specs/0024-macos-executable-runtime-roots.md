# Specification 0024: macOS Executable Runtime Roots

`runtime.executable_roots` grants macOS executable mapping access to explicitly configured runtime locations.

- Validate absolute roots and their native paths.
- Keep mapping authority separate from file reads and writes.
- Bind the `map-executable` capability to approval and the active macOS policy.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-config/resolve.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/src/resolve.rs) | Selected runtime roots |
| [`cageforge-macos/runtime.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/runtime.rs) | Platform baseline |
| [`cageforge-macos/seatbelt.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-macos/src/seatbelt.rs) | Executable mappings |
| [`cageforge/preflight.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/preflight.rs) | Grant binding |

## Loading programs

If a program outside the system runtime fails with
`ProgramRequiresExecutableRoot`, check its absolute path. The profile must
allow reads and include its runtime directory in `runtime.executable_roots`.
Choose a directory that exists and has no symlinked ancestors. A mapping
grant alone does not grant permission to read or write the files.

## Configuration

The selected profile may declare validated runtime roots in a platform overlay:

```toml
[profiles.tool.platforms.macos.filesystem]
system = "standard"
paths = [
  { path = "/opt/example-runtime", access = "read" },
]

[profiles.tool.platforms.macos.runtime]
executable_roots = ["/opt/example-runtime"]
```

`runtime.executable_roots` contains absolute directories. The config layer
validates only the portable TOML shape: empty, NUL-containing, relative,
parent-traversing, and duplicate paths are rejected. It selects the overlay
but does not decide which paths the macOS Seatbelt baseline treats as native
system runtime paths. That decision belongs to the macOS backend.

The macOS backend additionally rejects missing roots, symlinked ancestors,
non-directories, and roots not covered by effective read or write filesystem
access. The root is canonicalized before native policy generation. An absolute
command outside the backend's fixed executable baseline must be readable and
must be contained by an explicit executable root; otherwise preparation
returns a typed `ProgramRequiresRead` or `ProgramRequiresExecutableRoot`
failure before spawn.

Platform overlays validate path syntax for their declared target platform, so
one portable TOML document may contain all three operating-system overlays.
Only the selected overlay is resolved into the runtime context. This
capability remains macOS-specific: Linux and Windows reject a direct
executable-root context with a typed unsupported-capability error.

The runtime declaration never grants read or write access. Those permissions
remain ordinary filesystem rules and must be declared separately. A runtime
root is not inferred from `command.program`, `minimal`, or any other readable
path.

## Native enforcement

`PathResolutionContext` carries executable roots separately from root,
workspace, minimal, temporary, and current-directory inputs. Composition copies
them into the effective context without widening workspace roots. The backend
advertises `FilesystemExecutableMapping` only on macOS; Linux and Windows
reject a non-empty executable-root context with the typed unsupported
capability error rather than ignoring it.

The macOS filesystem plan validates every root before spawn. Seatbelt first
denies `file-map-executable` and then receives one allowlist for the fixed
system runtime roots plus the caller's canonical directories. The caller's
allowlist is separate from the normal `file-read*` and `file-write*` rules and
is narrowed by the effective deny paths and deny globs. The prepared request is
immutable after validation and every descendant inherits the same profile.

For every explicit read or executable root, the backend also grants
`file-read-metadata` and `file-test-existence` only for that root and its
parent path components. This permits macOS runtime path resolution through
directories such as a user-installed framework location without granting
directory contents, sibling paths, or write access. The metadata ancestors are
derived from the validated root, not from a global `/Users`, `/Library`, or
`/Applications` allowlist.

System runtime paths retain the fixed Seatbelt baseline. The baseline list is
owned by `cageforge-macos` and is used both by command validation and Seatbelt
policy generation. It is not duplicated in `cageforge-config` or
`cageforge-path`. This capability is for non-system runtime roots and must not
be implemented by granting executable mapping to all readable paths or the
whole filesystem.

## Permission and binding contract

The host-facing permission model represents the additional operation as the
stable filesystem capability label `map-executable`. A restricted request for
one runtime root contains both `read` and `map-executable` capabilities for
that root. A partial grant cannot remove either capability independently; the
launch fails closed instead of using an unapproved mapping.

Rust callers add roots with `PathResolutionContext::with_executable_root`.
Python and Java callers use the same TOML platform overlay through
`permission_request`/`permissionRequest`; their existing filesystem capability
accessors expose the same `map-executable` operation label. No binding adds a
macOS-specific launch method or path convention.

## Verification

The config tests cover parsing, platform selection, duplicate rejection, and
unsafe-path rejection. The backend API verifies unsupported capability
negotiation. The macOS native integration test builds a small Mach-O program
and a dynamic library in a temporary user runtime directory. The program
explicitly maps a sibling Mach-O executable payload with executable
permissions, proving that the child fails without `runtime.executable_roots`
and prints its marker successfully when the mapping capability is present. The
test runs inside the existing native macOS backend job; it is not a config-only
fixture.
