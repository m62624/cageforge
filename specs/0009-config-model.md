# Specification 0009: Cageforge Config Model

`Config` reads a trusted TOML document. Resolution produces one platform-specific profile and keeps the source context for diagnostics.

- Reject unknown fields and invalid inheritance graphs.
- Linearize inheritance once. Apply the platform overlay and validate the profile.
- Bind relative paths to one absolute host directory before launch. The directory grants no access.
- Accept `filesystem.system` as `minimal`, `standard` (default), or a list of absolute read-only paths. A list replaces all inherited system paths.
- Each `filesystem.paths` entry specifies one path or one deny glob. Omitted access means deny. An inherited denial cannot be widened.
- Use `filesystem.temp = "private"` for a directory owned by one execution. The default is `disabled`.
- Use one schema for the CLI and host integrations.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-config/model.rs`](../crates/cageforge-config/src/model.rs) | TOML input |
| [`cageforge-config/merge.rs`](../crates/cageforge-config/src/merge.rs) | Canonical merge |
| [`cageforge-config/resolve.rs`](../crates/cageforge-config/src/resolve.rs) | Profile and source context |
| [`cageforge-config/resolve/validation.rs`](../crates/cageforge-config/src/resolve/validation.rs) | Validation |
| [`cageforge-config/schema.rs`](../crates/cageforge-config/src/schema.rs) | JSON Schema |
| [`cageforge-config/error.rs`](../crates/cageforge-config/src/error.rs) | Typed failures and source context |

## Choosing a profile

If you supply only a command, `cageforge-cli run -- PROGRAM` uses the
built-in `standard` profile. Select another with `--preset NAME`. The CLI
never searches the project for configuration files.

Point `--config PATH` at a trusted TOML file. You can set `CAGEFORGE_CONFIG`
instead. A command-line path takes priority. To choose a saved copy,
unset `CAGEFORGE_CONFIG` and use `--saved NAME`. Select a profile inside
either file with `--profile NAME`. If you omit the profile name, the file
must set `default_profile`.

A file supplies the entire policy. You cannot combine it with a preset,
additional paths, network destinations or environment overrides on the
command line. This also applies when `CAGEFORGE_CONFIG` selects the file.

Use `cageforge-cli schema` to get the JSON Schema for your installed version.
Check field names against it. A matching schema does not guarantee that
the host can enforce the selected policy.

## TOML shape

```toml
default_profile = "workspace"

[profiles.workspace]
inherits = ["base"]
description = "Workspace development profile"

[profiles.workspace.workspace_roots]
"/work/shared" = true
"/work/generated" = false

[profiles.workspace.filesystem]
mode = "restricted"
glob_scan_max_depth = 8
additional_protected_paths = [".cargo"]
rules = [
  { target = "workspace-root", access = "write" },
]

[profiles.workspace.filesystem.security]
dangerously_allow_git_write = false

[profiles.workspace.network]
mode = "enabled"
domain_mode = "restricted"
local_network_access = "deny"
domains = [
  { pattern = "api.example.com:443", access = "allow" },
  { pattern = "[2001:db8::1]:443", access = "deny" },
]

[profiles.workspace.network.gateway]
handshake_timeout_ms = 10000
dns_timeout_ms = 10000
connect_timeout_ms = 10000
response_header_timeout_ms = 30000
relay_idle_timeout_ms = 300000
max_concurrent_connections = 128
max_requests_per_connection = 64
max_resolved_addresses = 64
http_header_bytes = 32768
relay_byte_limit = 1073741824

[profiles.workspace.command]
program = "cargo"
args = ["test", "--workspace"]

[profiles.workspace.command.environment]
inherit = "core"
set = { RUST_BACKTRACE = "1" }
remove = ["CARGO_TERM_COLOR"]

[profiles.workspace.command.environment.filters]
"CARGO_*" = "include"
"RUST_*" = "include"
"TOKEN_*" = "exclude"

[profiles.workspace.command.stdio]
stdin = "null"
stdout = "pipe"
stderr = "pipe"

[profiles.workspace.command.timeout]
mode = "limit"
milliseconds = 60000
```

Filesystem rule targets are `absolute`, `workspace`, `workspace-root`, `root`,
`minimal`, `tmpdir`, `slash-tmp`, `absolute-glob`, and `workspace-glob`.
Absolute and workspace paths are still validated by `cageforge-policy`.
macOS runtime mapping is an additional explicit `runtime.executable_roots`
declaration described in [Specification 0024](0024-macos-executable-runtime-roots.md);
it is not implied by a readable filesystem rule.

Network modes are `disabled`, `enabled`, and `external`. Domain and Unix
socket defaults are `disabled`, `enabled`, or `restricted`.
`local_network_access` is `deny` by default and can be explicitly set to
`allow` for resolved non-public destinations. Command stdio
modes are `inherit`, `null`, and `pipe`. `ResolvedProfile::configured_stdin()`
distinguishes an omitted setting from an explicit mode after all merges.
See [CLI input](0008-command-model.md#program-and-arguments) for the
interactive default. Timeout modes are `backend-default`, `limit`, and `disabled`.

Domain patterns are passed through `cageforge-policy` host normalization:
matching is case-insensitive, trailing dots are removed, exact ports and inclusive port ranges are preserved,
bracketed IPv6 literals are unwrapped, IP literals are canonicalized, and
`globset`-compatible wildcards, classes, ranges, and negative classes are
validated before resolution.
Working-directory values are passed to `cageforge-command`, which rejects
empty, NUL-containing, and parent-traversing paths before backend resolution.

## Resolution rules

- `default_profile` is optional in the document; `resolve_default` requires it.
- `inherits` is an ordered list. Parent profiles are merged from left to right
  using a stack-local cycle detector; shared ancestors are legal, while a
  repeated profile on the current resolution chain is rejected with the full
  cycle. A child overrides scalar values and an exact canonical rule target,
  while distinct rules remain available for specificity-based evaluation.
- Filesystem, domain, and local-IPC rules use deterministic canonical target
  keys. Filesystem selectors and glob declarations in a platform overlay use
  the selected `PathDialect` from `cageforge-path`; domain keys use the policy
  crate's host normalization, including ports, trailing dots, bracketed IP
  literals, and supported globs. An exact
  child target replaces an inherited target; overlapping but distinct targets
  are evaluated by specificity, and equal-specificity capability conflicts are
  resolved conservatively.
- Semantically duplicate filesystem targets, domains, protected paths, and
  local-IPC endpoints are rejected inside one profile. Parent-to-child canonical
  replacement remains the explicit inheritance override mechanism.
- Command argv replaces as a complete list when specified by the child.
- Environment assignments/removals and stdio fields merge by key; a child
  value overrides the inherited value.
- `description` is metadata for the selected profile. A child description
  replaces inherited metadata; an inherited description is not copied into a
  child that does not define one.
- `workspace_roots` is an inheritable path-to-enabled map. A child can disable
  an inherited declaration with `false`. Inheritance compares declarations
  using the selected target dialect from `cageforge-path`, including Windows
  case rules, before applying the child value. Resolution returns enabled path
  declarations in deterministic lexical order. A single profile rejects
  duplicate keys under the same target dialect; this preserves case-sensitive
  POSIX behavior while refusing ambiguous case-only duplicates on Windows. The
  backend resolves relative paths and registers absolute roots in its execution
  context.
- Gateway settings merge field by field. Omitted settings use secure
  `GatewayConfig` defaults, numeric settings must be positive and representable
  on the target, and the relay byte ceiling can be removed only through the
  explicit `relay_byte_limit = "unlimited"` spelling. Construction delegates to
  proxy-crate builders so TOML and direct Rust callers share one invariant.
- The upstream runtime state that combines profile roots with harness/runtime
  roots is tracked separately from TOML parsing; Cageforge keeps that merge at
  the native backend/context boundary.
- A backend must put its absolute runtime current directory in
  `PathResolutionContext`, even when the command has no explicit working
  directory. The backend API resolves an explicit relative cwd against it, or
  treats it as the inherited cwd, and checks the effective directory before
  preparation succeeds.
- `root` is a symbolic filesystem target. The selected backend must populate
  `PathResolutionContext` with POSIX `/` or the relevant Windows drive/UNC
  roots; config resolution never discovers system roots.
- Environment inheritance is `all`, `core`, or `none`; omitted inheritance
  means `core`. The canonical `filters` table maps patterns to `include` or
  `exclude`, rejects duplicate matcher identities, and merges those same
  identities by child override. Pattern identity preserves Unicode scalar
  boundaries exactly as `EnvironmentPattern` matching does, so one scalar
  whose lowercase form expands is not collapsed with several separately
  matched scalars. Variable set/remove names use the same
  case-insensitive identity during validation and inheritance merge. Excludes
  have precedence over includes; an explicit set is applied after exclusion
  and may intentionally restore its named variable. The backend defines the
  platform-specific `core` set. A backend that evaluates a hostname with
  `decision_for_domain_with_resolved_ips` supplies every resolved address and
  supplies an empty list after a failed or timed-out lookup. The config crate
  only stores the typed local-network choice; it never performs DNS.
  Native names that cannot be represented as Unicode remain distinct, but are
  removed conservatively whenever wildcard filtering is active.
- `additional_protected_paths` is additive. Restricted profiles protect `.git`
  below writable scopes by default. The explicit
  `[profiles.<name>.filesystem.security] dangerously_allow_git_write = true`
  opt-out is available for trusted callers that really need repository
  metadata writes; a later composer or backend may reject the request.
- Glob rules are portable deny rules. `read` and `write` glob access is rejected
  as a typed unsupported policy because native backend support is not uniform.
- Unknown TOML fields are errors. A typo must not silently produce a weaker
  policy.
- Unknown profiles, invalid profile names, missing command programs, inheritance
  cycles, invalid enum values, and invalid policy/command values are errors.
- A profile without a filesystem section resolves to an empty restricted policy;
  a profile without a network section resolves to disabled networking.
- A profile may omit `command`; this is useful for policy-only consumers.
- Composition with an outer safety limit is performed after resolution by
  `cageforge-policy-compose`; config never assumes that the requested profile
  is the effective policy.
- The JSON Schema uses typed enum values for modes, access, targets, filters,
  stdio, and timeouts, and describes unknown-field rejection. It does not
  replace semantic resolution checks such as inheritance cycles or policy
  safety validation.

All final values are constructed through `cageforge-policy`,
`cageforge-command`, and `cageforge-network-proxy`, so their path, mode, NUL,
environment, ownership, timeout, and resource invariants remain authoritative.

## Frozen upstream comparison

The frozen Codex baseline recorded in [UPSTREAM.md](../UPSTREAM.md) uses
full-string `to_lowercase()` keys in
`codex-rs/config/src/merge.rs::shell_environment_filter_entry` and in the
filter-table deserializer. Cageforge intentionally does not retain that
identity rule: a Unicode scalar whose lowercase mapping expands can otherwise
collide with several separately matched scalars, removing an inherited include
allowlist. Cageforge keys valid declarations by `EnvironmentPattern` itself,
so configuration validation, inheritance replacement, collection identity,
and runtime matching use one security contract. Invalid declarations retain a
separate raw fallback key and still fail through the typed command validation
path if they survive resolution.

## Public API

The crate exposes:

- `Config::from_toml` and `Config::from_file`;
- `profile_names`, `default_profile_name`, `resolve`, and `resolve_default`;
- `ResolvedProfile::policy` and `ResolvedProfile::command`;
- `ResolvedProfile::network_gateway`;
- `ResolvedProfile::description` and `ResolvedProfile::workspace_roots`;
- `ResolvedProfile::executable_roots` for selected native runtime roots;
- `config_schema_json` for editor and preflight tooling;
- `ConfigError::diagnostic` for stable JSON-ready diagnostics with parser
  locations when available;
- `ConfigError` with profile and field context.

Fields in the parsed representation remain private. Callers receive shared
references to resolved values and cannot mutate a profile into an unchecked
state.
