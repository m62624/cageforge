# Specification 0010: Effective Policy Composition

Call `compose` when the host sets a limit independent of the requested
profile. For example, a workspace requested for writing can remain
read-only under the host policy. Pass the resulting `EffectiveSandbox`
to the backend.

- Apply all layers to every decision. A request cannot expand its ceiling.
- Require matching ownership for external constraints.
- Expose immutable lowering views. Preserve constraints that cannot be flattened.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-policy-compose/ceiling.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy-compose/src/ceiling.rs) | Immutable owner limits and source metadata |
| [`cageforge-policy-compose/compose.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy-compose/src/compose.rs) | Intersection and validation |
| [`cageforge-policy-compose/context.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy-compose/src/context.rs) | Runtime roots |
| [`cageforge-policy-compose/environment.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy-compose/src/environment.rs) | Environment narrowing |
| [`cageforge-policy-compose/lowering.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy-compose/src/lowering.rs) | Backend views |
| [`cageforge-policy-compose/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-policy-compose/src/error.rs) | Composition failures |

## Independent ceilings

See [which permissions can change](0025-dynamic-permission-escalation.md#which-permissions-can-change)
with and without an owner ceiling.

Use `PolicyCeiling::builder` for a small owner policy. A path list also
allows read access to the standard runtime by default. Only the requested
system set can become visible. Resolve built-in sets with the host's
trusted runtime paths through `resolve_system`. The owner and the profile
need independent runtime paths. A custom system list supplies absolute
read-only paths. Resolve relative owner paths once, before intersection.

For example, a ceiling in `/owner/limits.toml` binds `data` to
`/owner/data`. An equivalent string needs the owner base `/owner`.
Applying either limit to a [profile](0009-config-model.md#choosing-a-profile)
bound to `/project` keeps the owner's path and all inherited limits.
The profile's own `data` still means `/project/data`. Neither base grants
access. A command working directory cannot move either set of rules.

Use `PolicyCeiling::from_limits` for independently selected filesystem,
network and environment constraints. An omitted area leaves the request
unchanged. An explicit restriction applies even if its permitted list is
empty. This constructor rejects empty definitions and environment
assignments.

Use `PolicyCeiling::intersect` to retain another mandatory source, or
`PolicyCeiling::intersection` for a collection. Selection order and
identical names across documents never remove a source.
`PolicyCeiling::sources` reports each declaration's name and base when
available and the areas it limits. The metadata is descriptive. Decisions
use the bound policies.

Inspect the original declarations through `PolicyCeiling::layers()`. Each
layer exposes its source, policy, environment, system paths and temp limit.
A missing limit leaves that area to the other layers. Check the combined
workspace root limit with `workspace_roots()`. Intersections share immutable
declarations. Resolving system paths on a copy leaves the original unchanged.

## Composition contract

`compose(CompositionRequest)` validates all policies and returns an
`EffectiveSandbox`. The result retains the requested and ceiling policies as
private components and exposes combined decision and requirement accessors
plus immutable lowering views. Evaluate all layers independently.
A restricted policy with no entries denies all access. Concatenating its
rules with another list could grant access by mistake.

- Filesystem decisions are evaluated against all policies. `Deny` is stronger
  than `Read`, and `Read` is stronger than `Write`.
- Network decisions are evaluated independently. A domain, IP address or
  Unix socket is allowed only when every applicable layer allows it.
  Within a layer, combine matching allows and subtract all matching denies.
  Across layers, intersect the results for the same address and port.
  For example, a `192.168.0.0/24:443` request and a `192.168.0.16/28:443`
  ceiling leave `192.168.0.16` through `192.168.0.31` on port 443.
  Check the [local exception](0006-policy-model.md#local-addresses) in
  each layer. A private prefix in one layer cannot grant an exception
  in another. For changes during a session,
  [check the entire request](0025-dynamic-permission-escalation.md#requesting-a-network-range)
  before approval.
- For [session limits](0013-network-proxy.md#session-limits), take the
  lowest byte limit and the lowest connection limit across all layers.
  Omitted values add no limit. Check the route after applying every layer.
  A finite limit on a Direct route returns
  `CompositionError::NetworkLimitsRequireProxy` before launch.
- Evaluate each layer against the same complete set of addresses in
  `EffectiveNetworkPolicy`. The composer performs no DNS lookup. An empty
  hostname snapshot represents failed resolution.
  A [CIDR deny](0006-policy-model.md#names-and-denied-addresses) in any
  layer rules out the entire target if one DNS answer matches.
- For a given boundary, `External` ownership requires the request and
  every layer to delegate enforcement and carry the same opaque
  `ExternalOwner` token. A local/external mismatch, missing owner proof, or
  unrelated owner is a typed composition error rather than a silent allow or
  deny conversion.
- Workspace limits intersect by retaining the narrower overlapping roots.
  Disjoint limits leave an empty set. Composition accepts only absolute
  roots, deduplicates them and rejects any explicit request outside this
  intersection. Runtime roots are filtered against the same limit. No
  ceiling creates a root absent from the request or context.
  `EffectiveSandbox::path_context` creates an opaque context whose workspace
  roots cannot be replaced by a broader caller context; symlink behavior
  remains at the backend boundary. The resulting `EffectivePathContext`
  preserves the supplied runtime roots, minimal paths, temporary paths, and
  current directory while narrowing only workspace roots. It exposes those
  paths through read-only accessors plus selector resolution. Its raw
  `PathResolutionContext` cannot be extracted and reused with a different
  policy.
- Environment composition chooses the least permissive base (`None`,
  `Core` or `All`). A broader `EnvironmentInput` is a typed error. Apply
  the [requested transformation](0008-command-model.md#environmentspec)
  once. Each owner evaluates the same resulting snapshot independently.
  Retain only requested name and value pairs that survive every layer.
  An owner cannot add a variable, replace a value or restore a removal.
- `PolicyCeiling::check_environment` checks explicit command assignments
  without reading the host environment. `EffectiveSandbox::with_environment`
  replaces only the request's environment. It keeps every owner limit,
  the filesystem context identity and the network policy.
- `.git` protection is preserved because every filesystem decision is checked
  against all complete policies. If any layer retains the default protected
  path, a write request below it cannot become writable through composition.
  A dangerous opt-out is effective only if all input policies opt out.

The effective types retain all component policies internally, but do not
expose an individual policy as a backend choice. They expose combined
decisions, aggregate requirements for capability negotiation,
and `lowering()` views that retain every rule-bearing layer required by a
native backend. Apply every layer together. Reject any combination the
backend cannot enforce. Composition first normalizes all `SandboxPolicy`
values to give duplicate filesystem targets deterministic semantics.
`EffectiveFilesystemPolicy::glob_scan_max_depth` combines the
depth requirements conservatively. The larger bounded depth wins. Any
relevant unbounded deny glob makes the result unbounded. Backend capability
checks and typed unsupported-capability errors belong to
[`cageforge-backend-api`](0011-backend-api-contract.md).

## Ownership boundary

`cageforge-policy-compose` owns:

- monotonic filesystem, network, environment, and workspace-root narrowing;
- external-enforcement owner-proof checks;
- typed composition and policy-evaluation errors;
- exposing combined decisions, aggregate backend requirements, and complete
  immutable lowering views for later native lowering;
- construction of a workspace-root-constrained runtime path context.

Effective symbolic filesystem selectors are evaluated only with that narrowed
context. An empty resolution is denied, so a caller cannot obtain a broad
workspace decision and apply it to roots that the composition excluded.
The context is bound to its originating effective result and cannot be mixed
with another composition.

It does not own:

- TOML parsing, profile inheritance, or schema generation;
- backend capability matrices or OS-specific support checks;
- runtime filesystem discovery, symlink resolution, or path case rules;
- process spawning, PTYs, stdio, timeouts, or network proxying;
- trust, approvals, telemetry, managed configuration, or Codex protocol types.

Those responsibilities remain in `cageforge-config`,
`cageforge-command`, `cageforge-backend-api`, or native backend crates as
appropriate.

## Backend safety contracts

Backends must use `ResolvedNetworkTarget` and the resolved connection flow from
`EffectiveNetworkPolicy`. Use `authorize_connection` to check one exact
`SocketAddr`. To try several addresses, `authorize_candidates` checks the
whole snapshot once per layer. It yields a separate decision for each
address in resolver order. Mixed ports fail the entire sequence. Connect
only with an `AuthorizedSocketAddr` from the corresponding decision.

`ExternalOwner` is only an opaque caller identity token. It does not prove
that an external sandbox exists or that it is enforcing anything.
It must be created explicitly with `ExternalOwner::new()`; the type has no
`Default` implementation because each new owner is a distinct identity.

`CoreEnvironment` and `EnvironmentInput::core` form the backend contract: a
backend must create the value only after selecting the platform's core
allowlist. The type does not authorize arbitrary inherited variables by
itself.

See the [native filesystem contract](0012-native-backend-safety-contract.md#filesystem-contract)
for object identity and enforcement.

The filesystem lowering view may group deny patterns across all layers by
identically spelled static search root. The plan retains each rule's identity
across all its workspace roots for per-rule limits. Planning performs no
filesystem I/O. All concrete matches require the effective filesystem decision.
