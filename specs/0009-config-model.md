# Specification 0009: Cageforge Config Model

`Config` reads a trusted TOML document. Resolution produces one platform-specific profile and keeps the source context for diagnostics.

- Reject unknown fields and invalid inheritance graphs.
- Linearize inheritance once. Apply the platform overlay and validate the profile.
- Bind relative paths to one absolute base per document before launch. The base grants no access.
- Profiles accept `filesystem.system` as `minimal`, `standard` (default), or a list of absolute read-only paths. A list replaces the inherited request.
- Each `filesystem.paths` entry specifies one path or one deny glob. Omitted access means deny. An inherited denial cannot be widened.
- Use `filesystem.temp = "private"` for [private temporary storage](0018-cageforge-facade.md#session-lifetime). The default is `disabled`.
- Use one schema for the CLI and host integrations.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-config/model.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/src/model.rs) | TOML input |
| [`cageforge-config/merge.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/src/merge.rs) | Canonical merge |
| [`cageforge-config/resolve.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/src/resolve.rs) | Profile and source context |
| [`cageforge-config/resolve/ceiling.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/src/resolve/ceiling.rs) | Named limits and source binding |
| [`cageforge-config/resolve/validation.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/src/resolve/validation.rs) | Validation |
| [`cageforge-config/schema.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/src/schema.rs) | JSON Schema |
| [`cageforge-config/error.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/src/error.rs) | Typed failures and source context |

See [Windows backend compatibility](0016-windows-backend-implementation.md#windows-backend-compatibility) for private temp, network modes and IPC.

## Library profile selection

Library callers supply a document directly. An explicit name selects that
profile even when the document declares another default. With no name,
resolution requires `default_profile`. An unknown name, invalid inheritance
or invalid platform section fails with the available source context.
The libraries never search for a file or choose the first profile.
Python and the JVM also treat an empty name as omitted. Rust keeps an
explicit name separate from default selection.

For example, a rule for `app` in `/work/config.toml` refers to `/work/app`.
Reading the same TOML as a string requires an absolute base for that rule.
A host override of `/project` resolves it to `/project/app` for either
input. See [profile binding](0018-cageforge-facade.md#resolve-a-profile).

## Platform settings

The caller selects a profile by name. Cageforge selects the matching
`platforms.linux`, `platforms.macos` or `platforms.windows` section for
the target OS. These sections create no additional profile names.
Selecting a target for a preview never changes where a command runs.
See the [inspect example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/CONFIGURATION_GUIDE.md#profiles-and-platform-settings).

In [inheritance order](#resolution-rules), apply each profile's common
fields first, followed by its target section if present. Common and
inherited settings still apply on systems with no matching section.
`ceilings.<name>.platforms.<os>` can add restrictions to a selected
owner ceiling. A platform section cannot lift an explicit denial or
an owner restriction. Reject unknown platform names and fields.

### Linux display settings

A Linux command can use a private display when its profile enables one.
The only display setting is `profiles.<name>.platforms.linux.gui.mode`.
Use `auto` for all available private protocols, `wayland` or `x11` for a
single required protocol, or `disabled` for an ordinary launch.
The mode inherits as a scalar. With no inherited value it defaults to
`disabled`. An explicit `disabled` replaces an inherited mode.

The [desktop example](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/linux-desktop.toml)
keeps IP access off on every platform. Linux applies the display setting.
Windows uses the example's explicit [named-pipe policy](0023-local-ipc-capability.md#windows-command-policy).
macOS ignores both sections.

A private display supports offline networking or Proxy. It excludes external
local sockets. It grants no access to additional files. These requirements
are checked after inheritance and platform selection. Reject unknown
fields, an empty `gui` table, duplicate declarations and placement outside
a profile's Linux section, even when resolving another target.

## Choosing a profile

Choose one source. Without a file, use `--read .` to read the current directory.
The CLI starts with standard system paths, no project access, no private
temp, no IP access and no approval prompts. It never searches the project
for a file.

`--config PATH` selects a trusted TOML file. Otherwise the CLI uses
`CAGEFORGE_CONFIG` if set. With either source, `--profile NAME` selects
that exact name in the file, overriding `default_profile`. Without a name,
`explain` lists the profiles and previews the default if present. The
`check` and `run` commands require a name or a declared default, even in a
file with just one profile.

A missing file, invalid document or unknown name stops the command.
`--profile` always requires a file. To start from an example, choose one
with `cageforge-cli manual examples` and save its TOML first.

With a file, set base permissions and approval in the document. Flags
such as `--read`, `--net` and `--approval-mode` conflict even when the
values agree. Supply a different program after `--` or use
`--request-read PATH` to ask for extra access with on-demand approval.

Relative paths and requests start in the file's directory. Inline rules
use the original launch directory. Changing the command's working
directory grants no access and leaves this base unchanged.

Use `cageforge-cli schema` to print the JSON Schema. An editor can use it
to check field names and types. Use `explain` to review the resolved policy
and `check` to test compatibility with the host before launch.

## Shared TOML examples

[`cageforge-config/templates`](https://github.com/m62624/cageforge/tree/main/crates/cageforge-config/templates)
owns the example documents. The [catalog and prerequisites](0019-cageforge-cli.md#toml-examples)
cover `read-only`, `read-write`, `network`, `on-demand`, `preflight`,
`ceiling`, `gateway` and `network-cidr`. Each document has a single profile. Its name and
`default_profile` match the exact, case-sensitive key.

| Consumer | List examples | Get the `read-only` document |
| --- | --- | --- |
| Rust | Iterate over `cageforge_config::CONFIG_TEMPLATES` or `cageforge::CONFIG_TEMPLATES` | Use the second element of the pair named `read-only`. |
| CLI | `cageforge-cli manual examples` | `cageforge-cli manual examples read-only` |
| Python | `Cageforge.template_names()` | `Cageforge.template_toml("read-only")` |
| Java / Kotlin | `Cageforge.templateNames()` | `Cageforge.templateToml("read-only")` |

All consumers list the names in the order defined by `CONFIG_TEMPLATES`.
Each bundled file has a one-line summary in its first `# ` comment before
the first table. The CLI uses it in the catalog, help and man page even
without the TOML parser. This convention applies only to bundled examples.
The profile's `description` remains available when resolving a saved file.

Each returns the same UTF-8 document with LF endings and one final newline.
Retrieval is offline and starts no sandbox. Load the text with a base for
relative paths or save it and select the file. A failed lookup never
falls back to another example. User-defined profiles have their own names.

The catalog has no `development`, `build`, `direct` or `proxy` aliases.
A saved file keeps its declared settings. A fresh `read-only` example
uses standard system paths. Set `filesystem.system = "minimal"` if you
need the smaller set. The `parser` feature of `cageforge-config` is on
by default. With default features disabled only the catalog is available.

## TOML shape

For a first run, use the [search profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/search.toml)
with the [CLI instructions](0019-cageforge-cli.md#user-contract).
The development profile below grants write access. Test it in a separate directory.
On Windows, review [pipe and socket requirements](0016-windows-backend-implementation.md#windows-backend-compatibility)
before you add the Windows settings.

```toml
default_profile = "development"

[profiles.development]
description = "Edit the project and keep secrets private"

[profiles.development.filesystem]
system = "standard"
temp = "private"
paths = [
  { path = ".", access = "read-write" },
  { path = "secrets", access = "deny" },
  { path = ".env" }, # Omitted access means deny.
]

[profiles.development.network]
mode = "disabled"
```

Each rule selects one `path` or one deny-only `glob`. Use `read`, `read-write` or `deny`.
A relative path uses the absolute parent of the file captured at load time.
An explicit host base replaces this default for that document only.
An in-memory document with relative rules requires an explicit absolute base
when bound for execution. The command directory cannot change this base.
A deny rule covers descendants. No rule can grant access to a filesystem root.
The system set is read-only. Select `standard` (default), `minimal`, or an array of absolute paths.
An array replaces the entire set. Use `[]` for no optional paths. Native requirements still apply.
Use `temp = "private"` for private temporary storage. The default is `disabled`.
A profile can have a one-line `description` with at most 160 Unicode scalar values. Control characters are invalid.

The `external` mode for files or networking describes an existing external
boundary. Composition requires a [matching external owner](0010-policy-composition.md).
Its identity alone proves no isolation. A TOML file cannot provide this
owner. Neither the CLI nor the native engines can run an external policy.

Network modes are `disabled`, `enabled`, and `external`. Domain and Unix
socket defaults are `disabled`, `enabled`, or `restricted`.
`local_network_access` is `deny` by default and can be explicitly set to
`allow` for resolved non-public destinations. Command stdio
modes are `inherit`, `null`, and `pipe`. The resolver tracks each stream separately.
An omitted field inherits its parent's choice. A platform override replaces
only the specified fields. Preserve explicit `inherit` as well as `pipe` and
`null` until the caller supplies defaults for the remaining streams.
See [standard streams](0008-command-model.md#standard-stream-compatibility). Timeout modes are `backend-default`, `limit`, and `disabled`.
After inheritance, `limit` requires a positive integer in
`command.timeout.milliseconds`. Omit this field for the other two modes.

Domain patterns are passed through `cageforge-policy` host normalization:
matching is case-insensitive, trailing dots are removed, exact ports and inclusive port ranges are preserved,
bracketed IPv6 literals are unwrapped, IP literals are canonicalized, and
`globset`-compatible wildcards, classes, ranges, and negative classes are
validated before resolution.
Working-directory values are passed to `cageforge-command`, which rejects
empty, NUL-containing, and parent-traversing paths before backend resolution.

## Owner limits

Name a limit in `[ceilings.NAME]`. Select it with `ceiling = "NAME"` on one
or more profiles. A child keeps all ceilings from its parents and can add
another one. A shared ancestor contributes once. The resolver rejects
empty or unknown references. The name refers only to the same document.
The host can load an independent owner document without profiles. It can
then pass that ceiling to several sandboxes. Each document keeps its own
base directory. Editing either file has no effect on a bound policy.

```toml
[ceilings.offline.network]
mode = "disabled"

[profiles.review]
ceiling = "offline"
```

An omitted area adds no restriction. Reject empty definitions and empty
sections. A definition must contain limits that apply to the selected
platform. Its platform section can fill an omitted socket mode. All
explicit common limits and all applicable platform limits remain in force.

- A filesystem section closes the list of project paths. Repeat every
  permitted path. Use `paths = []` to allow none. Specify `system` to
  include read-only runtime paths. Private temporary storage requires
  compatible owner and request settings.
- A domain or socket list implies restricted access unless an explicit
  mode says otherwise. An empty restricted list allows no destinations.
  A local IPC limit alone leaves IP access unchanged.
- A `network_limits` table sets [session limits](#session-network-limits).
  It leaves the list of destinations, local addresses and IPC rules unchanged.
- The environment may limit `inherit`, `filters` and `remove`. Omitting
  the inheritance limit preserves the requested base. An explicit base
  can narrow inheritance. No owner can assign a value, select a command
  or backend, configure a gateway or approve a request.

A [bound policy](0010-policy-composition.md#independent-ceilings) retains
these limits when a host adds a separate ceiling, changes a command or
approves access. A requested rule grants nothing beyond their intersection.

## Subnets in TOML

Use the same `network.domains[].pattern` in profiles and ceilings.
Accept a host, IP or [CIDR prefix](0006-policy-model.md#cidr-network-rules)
with an optional port or inclusive port range. JSON Schema describes a
string. The policy parser checks alignment and port bounds. Inheritance
compares canonical patterns, including the port. A narrower prefix keeps
its own rule. Each inherited ceiling still applies independently.

The [network-cidr document](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/templates/network-cidr.toml)
allows the private subnet `192.168.0.0/24` on port 443 with one exception.
It keeps `local_network_access = "deny"`. An aligned private subnet
permits direct IP destinations inside that subnet. A name still needs its
own permission. The `/32` denial also applies to resolved DNS addresses.

| Destination | Decision |
| --- | --- |
| `192.168.0.104:443` | Allow |
| `192.168.0.42:443` | Deny by exception |
| `192.168.0.104:80` | Deny by port |
| `192.168.1.104:443` | Deny outside the subnet |
| `service.example:443` | Deny because the name has no rule |

See [IPv4 prefixes](https://www.rfc-editor.org/rfc/rfc4632.html#section-3.1)
and [IPv6 prefixes](https://www.rfc-editor.org/rfc/rfc4291.html#section-2.3).
Cageforge adds the port suffix and uses brackets around IPv6 prefixes with
ports, for example `[fd12:3456::/48]:8000-8099`.

## Session network limits

Use `network_limits` to share one allowance across the commands in a
session. Set the starting values in the profile. To cap what the host
can approve later, set the maximum values in a trusted ceiling.

```toml
[ceilings.owner.network_limits]
bytes = 1073741824
connections = 8

[profiles.agent]
ceiling = "owner"
approval.mode = "on-demand"

[profiles.agent.network_limits]
bytes = 104857600
connections = 4
```

This profile starts offline. If the host approves a destination, the
session can transfer up to 100 MiB with four simultaneous connections.
The owner permits increases up to 1 GiB and eight connections. A change
to the allowance keeps the bytes already spent.

| Field | Value | What it counts |
| --- | --- | --- |
| `bytes` | Positive 64-bit unsigned integer | Proxy payload in both directions across all requests and tunnels |
| `connections` | Positive integer up to 4294967295 | Simultaneous client connections to the proxy |

For profiles shared with the JVM, keep `bytes` within a positive `Long`
and `connections` within a positive `Int`.

Include at least one field. Omit the table for no additional limit.
Each profile field inherits independently. A platform overlay can replace
one value and keep the other. Each owner field applies independently too.
The lowest specified value wins across all owners and the requested policy.
An omitted owner field adds no restriction.

Use Offline or Proxy for the entire session. Cageforge rejects finite
limits on Direct and externally managed routes because their traffic
bypasses the proxy. If the session started with Direct, start a new
session to enforce a limit.
`network.gateway.relay_byte_limit` still bounds one HTTP exchange or
tunnel. Each `OneShot` launch has its own allowance. See the
[accounting rules](0013-network-proxy.md#session-limits) and the
[runnable profile](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/network-limits.toml).

## Approval

Set `approval.mode` to `disabled`, `preflight`, `on-demand` or
`preflight-and-on-demand`. See [approval modes](0025-dynamic-permission-escalation.md#approval-modes).
`persistence` limits each decision to `launch`, `session` or `persistent`.
A profile cannot approve a request. Keep the optional profile description
separate from the optional reason supplied by the application.

## Resolution rules

- `default_profile` is optional in the document; `resolve_default` requires it.
- `inherits` is an ordered list. Parent profiles are merged from left to right
  using a stack-local cycle detector; shared ancestors are legal, while a
  repeated profile on the current resolution chain is rejected with the full
  cycle. A child overrides scalar values and an exact canonical allow rule,
  while distinct rules remain available for specificity-based evaluation.
- Filesystem, domain, and local-IPC rules use deterministic canonical target
  keys. Filesystem selectors and glob declarations in a platform overlay use
  the selected `PathDialect` from `cageforge-path`; domain keys use the policy
  crate's host normalization, including ports, trailing dots, bracketed IP
  literals, and supported globs. An exact
  child target can replace an inherited allow rule. A filesystem deny always wins. Overlapping but distinct allow rules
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
- A profile can replace the inherited system set. Each path keeps its own
  access rule. An inherited deny remains in force after an override.
- Gateway settings merge field by field. Omitted settings use secure
  `GatewayConfig` defaults, numeric settings must be positive and representable
  on the target, and the relay byte ceiling can be removed only through the
  explicit `relay_byte_limit = "unlimited"` spelling. Construction delegates to
  proxy-crate builders so TOML and direct Rust callers share one invariant.
- All file and string loaders convert CRLF and lone CR to LF before parsing,
  reporting source locations and computing the default approval digest.
  Escaped characters, spaces and a final newline still affect identity.
  A host that supplies its own digest is responsible for its input.
- `Config::from_file` records the absolute directory containing the file.
  The host can supply an explicit absolute base for this document.
  In-memory TOML needs a supplied base when a selected rule, working
  directory or owner path is relative. An independent owner document keeps
  its own base. Binding resolves the template working directory before
  [backend preparation](0011-backend-api-contract.md#preflight-behavior).
- The TOML `path` value names a literal file or directory. Only a separate
  `glob` value selects a pattern.
- Profiles support `all`, `core` and `none` for environment inheritance.
  The default for a profile is `core`. The `filters` table maps patterns to `include` or
  `exclude`, rejects duplicate matcher identities, and merges those same
  identities by child override. Pattern identity preserves Unicode scalar
  boundaries exactly as `EnvironmentPattern` matching does, so one scalar
  whose lowercase form expands is not collapsed with several separately
  matched scalars. Variable set/remove names use the same
  case-insensitive identity during validation and inheritance merge. Excludes
  have precedence over includes; an explicit set is applied after exclusion
  and may intentionally restore its named variable. The backend defines the
  platform-specific `core` set. Native names that cannot be represented
  as Unicode remain distinct. Wildcard filtering removes them conservatively.
- The config crate stores the typed local-network choice without performing
  DNS. The [resolved target contract](0005-shared-path-and-network-target-semantics.md#resolved-network-target-contract)
  requires every resolved address, or an empty result on lookup failure.
- `additional_protected_paths` is additive. Restricted profiles protect `.git`
  below writable scopes by default. The explicit
  `[profiles.<name>.filesystem.security] dangerously_allow_git_write = true`
  opt-out is available for trusted callers that really need repository
  metadata writes; a later composer or backend may reject the request.
- Glob rules only support `deny`. Reject `read` and `read-write`.
- Unknown TOML fields are errors. A typo must not silently produce a weaker
  policy.
- Unknown profiles, invalid profile names, missing programs in templates, inheritance
  cycles, invalid enum values, and invalid policy/command values are errors.
- A profile without a filesystem section resolves to a restricted policy with standard system reads.
  A profile without a network section resolves to disabled networking.
- A profile may omit `command`; this is useful for policy-only consumers.
  To set defaults for programs supplied by the caller, specify only
  `working_directory` or `environment` or both in the command table.
  These settings grant no filesystem access. A command with arguments,
  stdio or a timeout requires a program after inheritance. An empty
  command table is invalid.
- `ResolvedProfile::policy` returns the request. Pass its owner limits
  and all independent limits to `cageforge-policy-compose` to obtain the
  effective policy.
- The JSON Schema uses typed enum values for modes, access, targets, filters,
  stdio, and timeouts, and describes unknown-field rejection. It does not
  replace semantic resolution checks such as inheritance cycles or policy
  safety validation.

All final values are constructed through `cageforge-policy`,
`cageforge-command`, and `cageforge-network-proxy`, so their path, mode, NUL,
environment, ownership, timeout, and resource invariants remain authoritative.

## Frozen upstream comparison

The frozen Codex baseline recorded in [UPSTREAM.md](https://github.com/m62624/cageforge/blob/main/UPSTREAM.md) uses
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
- `base_directory`, `ceiling_names`, `resolve_ceiling` and `LoadPolicyCeiling` for trusted sources.
- `ResolvedProfile::ceiling`, `ResolvedProfile::ceiling_names` and `ResolvedProfile::requires_base`.
- `profile_names`, `default_profile_name`, `resolve`, and `resolve_default`;
- `ResolvedProfile::policy` and `ResolvedProfile::command`;
- `ResolvedProfile::network_gateway`;
- `ResolvedProfile::description` and `ResolvedProfile::system` and `ResolvedProfile::temp`;
- `config_schema_json` for editor and preflight tooling;
- `ConfigError::diagnostic` for stable JSON-ready diagnostics with parser
  locations when available;
- `ConfigError` with profile and field context.

Fields in the parsed representation remain private. Callers receive shared
references to resolved values and cannot mutate a profile into an unchecked
state.
