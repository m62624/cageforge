# Cageforge contributor instructions

## Before editing

- Read `specs/0001-project-charter-and-licensing.md`, `NOTICE`, `THIRD_PARTY_NOTICES.md`
  and `UPSTREAM.md`. Read the instructions for each affected directory and its contract
  in `specs/`.
- For every public capability, read `crates/bindings/AGENTS.md`. This includes changes
  confined to Rust, the configuration schema or a native backend.
- For a contract change, update the relevant specification and the tests that
  demonstrate the change. Resolve a conflict in the contract before changing
  enforcement.

## Where a change belongs

Follow the [contract owners](https://github.com/m62624/cageforge/blob/main/specs/0003-crate-api-audit.md#contract-owners)
and each package's local guide. Put a rule in the lowest layer that has the information
to decide it. Share that decision across callers. Repeat checks of mutable state at
the point of use.

- The models validate inputs. Composition intersects owner limits. The backend contract
  binds preparation to the selected instance. Each OS owns enforcement, native resource
  layout and native error classification.
- The facade coordinates sessions and requests. CLI and
  [language adapters](https://github.com/m62624/cageforge/blob/main/crates/bindings/AGENTS.md)
  present the result. Keep commands and language-specific advice in the interface.
- Review new dependencies with the [CI rules](https://github.com/m62624/cageforge/blob/main/ci/AGENTS.md).
  Every workspace member needs its own `AGENTS.md` with the package name and sections
  for Ownership, Boundaries and Verification.

## Ownership and provenance

- Keep Cageforge independent. Use upstream names only for accurate attribution. Keep
  product protocols, compatibility aliases, telemetry and host integrations out of the
  general API. A compatibility layer requires an explicit specification decision.
- Preserve copyright, notices and licenses. Use Specification 0002 for source
  classification. Start independently authored Rust files with
  `// SPDX-License-Identifier: Apache-2.0`. Do not label independent code as derived.
- Record the source path, exact revision, original copyright and material changes before
  importing derived code. Keep third-party licenses intact. Only `cageforge-bwrap` may
  build the bundled Bubblewrap source.
- Use the frozen revision in `upstream-review.toml`. Never fetch or advance it
  automatically. Before changing native behavior, inspect each affected upstream API,
  rule and invariant line by line at that revision. Document retained behavior and
  intentional differences in the relevant backend specification. Add native tests.
  Review a baseline change separately. Compare Bubblewrap behavior with the baseline and
  obtain the source from its official project.

## Public contract

- Keep one policy engine in Rust. Make each user operation available to Rust, Python,
  Java and Kotlin on the same supported backend. Expose runtime operations directly.
  Complex static policy can use shared TOML. Update the capability inventory, examples,
  bindings and behavior checks together.
- Keep the facade usable through public imports. Keep native crates independent of the
  facade. Put host-specific code in adapters. Never require a consumer to use a hidden
  interface.
- Use Specifications 0005–0013 for shared semantics, 0014–0017 for native execution,
  0018–0022 for the facade, CLI, bindings and store, and 0023–0027 for IPC, program
  loading, approval, diagnostics and helpers.
- For Linux check the actual kernel capabilities and the verified helper. On macOS use the
  same Seatbelt filters for reads and executable mappings. Check process ownership
  separately. For Windows read the local instructions before changing either engine.

## Authority and lifecycle

- Validate every constructor, builder and alternate entry before handoff. Keep checked
  representations private. Reject invalid modes, NUL bytes and parent traversal.
  Preserve native paths and explicit argv. Never infer access from an argument, cwd,
  environment variable or error.
- Use `cageforge-path` for lexical identity and containment. Compile policy patterns in
  `cageforge-policy`. Keep the path crate independent of policy. Test native path forms,
  aliases and nested exclusions.
- Compose all mandatory limits. Bind decisions to verified context and the exact target.
  Keep requested and maximum environments separate. Use a typed environment base. A core
  environment contains only backend-selected values.
- Keep denials, invalid inputs and external ownership distinct. An `ExternalOwner`
  identifies a caller. It does not establish enforcement. Do not reduce a contextual
  decision to a matched rule or boolean.
- Use the same identity for matching, `Eq`, `Hash` and collection `Ord`. Derive these
  traits only when structural comparison matches that identity. Otherwise use a
  canonical key or implement the traits manually. Keep display spelling out of the key.
  Normalize duplicates in case-insensitive namespaces. Follow the target filesystem's
  rules for paths. Never use a path key as proof of file identity for ACL changes.
  Test equivalent spellings, distinct names and lookup in hashed and ordered collections.
- Use explicit narrowing for access decisions. Do not derive precedence from `Ord`.
- Construct fresh authority identities explicitly. Do not implement `Default` for
  `BackendIdentity` or `ExternalOwner`. Prevent copying or cloning that detaches checked
  authority or duplicates ownership.
- Bind prepared requests to the selected backend instance and type. Pass complete
  immutable filesystem and network views to native execution. Reject unsupported
  policies before launch. Never retry with weaker access.
- Use native identity checks for links, mount points, reparse points and concurrent path
  changes. Recheck the exact address in `ResolvedNetworkTarget` immediately before
  connecting.
- Retain all enforcement resources through confirmed termination of the owned tree. A
  failed wait does not prove termination. Keep recovery safe on failure and retry.
- Use authenticated, bounded, versioned, typed helper messages. Preserve typed failures
  and nested causes. Map failures to documented error categories in each language. Send
  a safe diagnostic to stderr only after reporting a structured failure or when the
  transport cannot be established. Never parse program output as a control protocol.
- Apply the FFI rules to every adapter. Contain panics. Validate nulls, lengths,
  encodings, integer conversions and handle state. Keep one owner and one release path.
  Retain active references. Document lock order. Release interpreter locks, monitors and
  shared locks before blocking, callbacks or re-entry. Test concurrent use and close.

## Code, tests and release

- For changes under `.github/workflows/` or `ci/`, follow
  [the CI instructions](https://github.com/m62624/cageforge/blob/main/ci/AGENTS.md).
- Group related imports. Declare Rust types before implementations, with composites
  before their component types. Keep implementation order consistent. Group private
  helpers by responsibility. Preserve macro scope, documentation and public behavior
  during rearrangement.
- Parse trusted application configuration with the shared resolver. Linearize
  inheritance once and use indexed canonical merges. Do not truncate valid input or add
  arbitrary limits without a specification decision.
- Prefer black-box tests in each crate's `tests/` directory. Use unit tests for private
  invariants. Do not add production hooks or widen visibility solely for tests. Include
  success, denial, failure and recovery where applicable.
- Use exact `target_os` guards. Check the actual backend on the matching OS.
  Cross-compilation and skipped tests do not verify native behavior. Follow
  `ci/README.md` for the current commands, required jobs and artifact checks.
- Write compact English guides. Use short active sentences and one term per concept.
  Give each package a useful first task, its prerequisites and a checkable result.
  Explain changes to the system or permissions before the step. Keep full rules in
  the relevant specification. Keep project history and test counts out of guides.
- Link crate names to crates.io, Rust API items to docs.rs (latest) and project files
  to GitHub (main). Use relative links between specifications and intra-doc links
  within Rustdoc. Preserve pinned provenance links. Check the published examples and
  indexes with the tools in `ci/README.md`.
- Keep specifications in dependency order. Update references when a file or heading
  changes. Keep temporary evidence in the change review.
- Keep each Cageforge `bwrap.sha256` file exactly 64 lowercase ASCII hex bytes.
  Never trim it or append a line ending. Use `ci/dist/stage_binding.py` in CI and
  release builds. Test the helper archive, JAR and wheel against the same bytes.
  Run `python3 ci/dist/test-binding-resources.py` before pushing changes to packaging.
- Use conventional commits. Leave workspace release versions, dependency pins for
  workspace crates and matching lock entries to release CI. Only the authorized
  `pin/vX.Y.Z` workflow prepares a release. Never publish or create release tags to
  bypass it.
