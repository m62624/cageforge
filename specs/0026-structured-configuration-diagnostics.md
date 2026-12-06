# Specification 0026: Structured Configuration Diagnostics

Status: active implementation contract

## Purpose

Cageforge configuration failures must be useful to both a human invoking the
CLI and a host language binding. A display string is not the API contract.
Rust exposes the typed error; the CLI renders one concise diagnostic; Python
and Java preserve the same category and source metadata in their exception
types.

## Configuration boundary

`cageforge-config` parses TOML, selects the requested platform overlay, merges
profiles, and validates portable configuration invariants. It does not decide
which paths a native backend treats as system runtime paths or how a native
policy is lowered. Backend-specific checks belong to the selected backend and
must return that backend's typed error before spawn.

Each `ConfigError` may carry `ConfigErrorContext` containing:

- the configuration path, when the source came from a file;
- the selected `PlatformId`;
- the source line, column, byte offset, and span length;
- the profile and logical field identified by the error.

`ConfigDiagnostic` exposes a stable code, severity, message, profile, field,
platform, command, path, and source location. `to_json()` is for machines; the
CLI uses `render_human()` and must not require callers to parse a display
string. A resolved profile retains source metadata separately from its
semantic policy value. Native adapters use that metadata to attach the
selected profile, effective command, logical field, and TOML line/column to a
backend failure without making the backend parse TOML.

When the facade is built with its `config` feature, Rust applications use
`cageforge::config_diagnostic_for_runtime_failure` for the same combination.
The helper accepts the retained `ProfileSourceContext`, an optional effective
command, and the original typed native error. It does not replace that error;
it only applies the backend-owned diagnostic metadata to the config-owned
source context.

## Native boundary

The selected backend performs native capability checks after composition and
before process creation. For macOS, Seatbelt owns the fixed executable
baseline and checks absolute custom programs against effective read access and
explicit `runtime.executable_roots`. It returns typed errors such as
`ProgramRequiresRead` and `ProgramRequiresExecutableRoot`; config does not
duplicate the Seatbelt baseline. The CLI, Rust facade helper, and
host-language adapters may wrap the typed native cause in a source-aware
diagnostic, but must retain the original typed error for programmatic
inspection.

The portable `cageforge-backend-api` crate defines the minimal
`BackendDiagnostic` trait and `BackendDiagnosticMetadata` value used by
adapters. Each native backend implements that trait for its own public typed
errors and owns the mapping of platform-specific variants to stable codes and
portable fields. A caller using a native backend crate directly can inspect
the complete OS-specific error and optionally call the trait method; the
facade adds only source-chain dispatch for callers whose errors are already
wrapped behind `dyn Error`.

## Foreign bindings

Python raises `CageforgeConfigurationError` for config failures and
`CageforgeLaunchError` for source-aware native launch failures. Java raises
`CageforgeConfigurationException` and `CageforgeLaunchException` respectively.
Both pairs expose the stable attributes `code`, `config_path`, `profile`,
`platform`, `field`, `line`, `column`, and `command` where available.
Bindings must preserve the error category and nested native cause, use the same
platform-specific native diagnostic codes and logical fields as the CLI, never
let a Rust panic cross FFI, and never use raw stderr or a sentinel success value
as the public error protocol.

The [Windows command policy](0023-local-ipc-capability.md#windows-command-policy) specifies the diagnostic code and owner guidance for an unsupported strict launch.

## Verification

Rust tests cover typed variants, shared native-code classification, source
context, platform overlays, and native preflight failures. CLI snapshots cover
generic Linux/Windows failures and every macOS runtime/read variant, including
the platform, command, profile, field, and source location. Python and Java
tests verify the stable exception category and metadata; their launch adapters
reuse the same native-code classifier. Native jobs remain responsible for
executing the backend-specific checks on their actual operating system.

## Execution and enforcement diagnostics

This contract extends the configuration diagnostic to every public operation
which can report a Cageforge failure, including operations without a TOML
profile. The same failure must carry the same stable classification through
the native crate, facade, CLI, Python extension and Java/Kotlin binding.
An application consuming these APIs must be able to choose a recovery action
without matching an English sentence or branching on the host OS.

### Portable report and typed causes

Expose an owned, inspectable diagnostic value at the facade. Separate the
portable category, the stable detailed code and the original cause. For
example, a native program-read preflight failure on macOS has the portable
category `policy_denied` and retains `macos_program_requires_read`. A call
which returns only Win32 error 5 during spawn has category `launch`; error 5
alone does not identify a rule. Maintain one mapping per domain or backend
and share it across adapters. Use extensible Rust enums for closed decisions
with planned extension (e.g. category and stage), stable wire strings and
typed optional context for OS-specific facts. Keep OS-specific dependencies
behind the existing platform boundaries.

Preserve existing Rust result types, concrete native enums and
`Error::source()` chains. Boxing a source at an existing dynamic boundary is
valid. A bare `Box<dyn Error>` or string alone cannot carry the portable
contract. Configuration remains owned by `cageforge-config`, composition by
the policy composer, and errno/status classification by the native adapter.
Extend the existing diagnostic metadata API compatibly. Keep the portable
runtime report available without the optional config feature. Preserve the
existing `ConfigDiagnostic::to_json()` shape for its current callers.

The public report uses the following version-one envelope. The
[diagnostic code registry](../crates/cageforge-backend-api/diagnostic-codes.md)
documents codes, category, producing stage, and supported optional fields. The
registry must account for existing and new codes as diagnostic coverage grows. Existing code strings retain their
meaning. Bindings accept unknown detailed codes and future optional fields.

| Field | Contract |
|---|---|
| `schema_version`, `category`, `code`, `severity`, `message`, `stage` | Required. Version is integer 1. Cageforge-authored messages and hints are English. Use a stable category from configuration, composition, permission, policy_denied, unsupported, setup, launch, runtime, limit, timeout, stream, cleanup or internal. Stage identifies where the failure surfaced, e.g. config_load, compose, authorize, prepare, spawn, run, wait, cleanup. Preserve finer distinctions with detailed codes. |
| `platform`, `operation`, `resource` | Native platform when relevant; concrete operation when known; typed resource kind and safe display value when known. Support paths, IPC endpoints, network destinations, environment names and limit names. An error may identify the operation without identifying its resource. |
| `profile`, `config_path`, `field`, `location`, `command` | Carry Specification 0026 metadata using existing location conventions. Command identifies the executable by default. Programmatic profiles can lack a source file. |
| `source_excerpt` | Optional bounded display of the original TOML line with a marker relative to the excerpt. Retain the full source location separately. Report the excerpt start column, marker column and length, and whether the text was redacted or truncated. Build the excerpt from the same source document, not a later file read. Default excerpts must not reveal arbitrary values, unknown keys, or credentials; preserve fixed public schema tokens and safe syntax, and mask other characters without shifting the marker. |
| `decision_source`, `authority`, `rule`, `hint` | Distinguish Cageforge policy, explicit owner decision, OS, child and unknown. Attribute a rule only to an actual decision. If known, identify the contributing layer, profile, rule and source location of the effective constraint. Identify who controls it. Provide an actionable hint only when supported by that evidence and authority. |
| `native` | Optional list of typed native facts with a namespace, numeric or symbolic code and optional API name. Keep errno, Win32, NTSTATUS, HRESULT and signals distinct. Keep NetAPI status and process exit codes distinct as well. If a typed result supplies a numeric status without its namespace, preserve it as `unclassified` rather than guessing a namespace. Use unsigned 32-bit numbers for Windows status bit patterns. Preserve both codes only when the mapping was observed. Keep any OS-provided text marked as native detail; classification and English summary must work under a non-English OS locale. |
| `workload_state` | For execution failures distinguish not_created, created, user_code_started and unknown. A process handle demonstrates creation; a loader failure or absent report alone cannot establish entry into user code. |
| `causes` | Optional bounded ordered list of classified causal summaries (category, detailed code and safe English message), separate from secondary errors. Rust retains the original typed source chain. |
| `related`, `trace` | Optional ordered secondary diagnostics and bounded observations. Each related entry is a complete report, not another cause of the primary failure; retain repeated codes separately. A cleanup or trace failure must preserve the primary error. Omit unavailable optional fields. Never populate a fabricated path, location, process, owner or rule. |
| `causes_dropped`, `related_dropped` | Optional positive counts of omitted entries when the corresponding list is bounded. |

### Evidence and advice

1. For a policy decision, report the effective rule and deciding layer where
   available. Distinguish a package request, inherited ceiling, explicit deny,
   owner rejection, expired request, missing grant, and unsupported backend.
   If an outer owner must approve access, a child-profile edit cannot be the fix.
2. For an OS denial associated with one observed call, preserve the operation,
   resource and status actually observed. Mark the event as causal only when
   the decision or propagation to the failed operation is established.
   Multiple failures in the same process or time interval are observations;
   their timestamps alone do not identify the terminating event.
3. When only a final status exists, explain the failed stage and the specific
   missing information. A permission hint requires both a known authorization
   cause and a change within the identified owner's authority. Allowing a whole
   volume, disabling enforcement, changing a system ACL or escalating to
   administrator does not follow from a generic access denial.
4. A child exit code, signal and stderr retain their existing process-result
   semantics. A diagnostic collector may observe an optional denied operation
   followed by successful completion. Preserve success and emit no grant hint.
   Capture child-authored text as untrusted output with its original language.
5. Keep launch, workload and teardown outcomes distinct. If teardown is the
   sole Cageforge failure, report it as primary while retaining the known child
   outcome. Attach concurrent or subsequent cleanup failures to an existing
   primary failure. A collector failure alone cannot convert child success into
   a policy denial.

### Rendering, bindings and trace

All user-facing cageforge-cli commands, including permission/store actions and
Windows setup commands, support the global `--diagnostic-format human|json`.
Human is the default. Apply the choice to usage/argument errors too when a valid
global selection precedes the error. Respect the child argv boundary after
`--`. Preserve help/version, existing success formats, child streams and exit
codes. Cageforge emits a concise English error to stderr in human mode. Include
available resource, policy origin or OS code and one supported action. In JSON
mode emit one complete report per failed command on stderr as a single JSON
line, with related errors inside that record. Preserve inherited child stderr;
a merged transcript can contain child bytes. Consumers needing reliable
structured-only delivery must use a binding or a dedicated diagnostic sink.
Existing helper and elevated-setup wire protocols retain their structured
channels and framing. Apply the human/JSON contract at the user-facing
boundary; never recover structured facts by scraping a helper's console.

Example for a launcher with only a final Windows error:

```text
[launch_failed] Windows denied process creation (CreateProcessW, Win32 5).
The requested object is unknown.
```

```json
{"schema_version":1,"category":"launch","code":"launch_failed","severity":"error","message":"Windows denied process creation.","stage":"spawn","platform":"windows","operation":"create_process","decision_source":"os","workload_state":"unknown","native":[{"domain":"win32","code":5,"api":"CreateProcessW"}]}
```

Rust callers can inspect the report, render English text or serialize it. Python
and Java/Kotlin retain their existing exception hierarchies, legacy attributes,
constructors and cause semantics. Expose the report on the common exception
base with typed accessors or a documented read-only data object and a lossless
JSON view. Update generated Python stubs and the JVM public API. Cover launch,
configuration, permission, escalation/store, setup, process and stream errors
including paths without source metadata. Preserve missing fields, nested causes
and unsigned native codes through PyO3 and JNI. Human display must remain
usable for an uncaught exception. No panic, opaque string-only conversion or
locale-dependent parsing across FFI.

Expose a short causal chain on ordinary failures. Detailed operation tracing
is explicit opt-in via a library option and CLI `--diagnostic-trace`. Attach a
bounded summary to the report; provide a caller-selected sink for events when
successful commands need a trace. Report backend, available collectors,
correlation to execution and process/descendant when known, operation, safe
resource, outcome and evidence origin. Distinguish confirmed cause, observation
and unknown attribution. Record dropped/truncated events and unavailable or
unauthorized collectors explicitly. Bound memory, event counts and bytes.
Keep concurrent runs separate, including across PID reuse. Default reports
exclude environment values, credentials, pipe payloads, file contents, raw
command arguments and raw traces. Escape control characters in human output.
Diagnostic enablement never changes grants, execution identity, host audit
policy, sandbox settings or retry behavior. Preserve the initial result if the
sink fails. Document native observability on each supported OS; full syscall
coverage is not a prerequisite for truthful reporting.

### Coverage matrix and acceptance

Maintain a checked-in mapping from each public failing operation and each
`BackendCapability` variant to its diagnostic scenarios, applicable native
platforms, evidence available there, test identifiers and expected portable
category/code. The portable capability negotiation contract is documented in the
[capability diagnostic matrix](../crates/cageforge-backend-api/capability-diagnostic-matrix.md). Account for unsupported combinations and capabilities delegated
to an external owner. The implementation PR must cover at least these families:

| Family | Scenarios and platform-specific evidence |
|---|---|
| Inputs and composition | Missing/unreadable config, malformed TOML and source span, invalid overlay, unknown field/profile, invalid command/cwd, conflicting rules, inherited ceilings, explicit caller context without TOML. |
| Permissions and setup | Store access, locking and malformed state; owner refusal, timeout and stale grant; unsupported operation and backend initialization. Exercise missing/stale Windows setup and unsupported features on other hosts. |
| Filesystem and execution | Read, write, create, delete, execute, directory traversal, restricted subpaths, runtime roots, globs, missing paths; executable/interpreter or dependency lookup, stdio setup and descendant spawn. Distinguish observed missing files from guessed missing libraries. |
| Network and local IPC | Denied/approved socket and proxy routes, address/port, capability and direction when known; Unix-domain endpoints on Linux/macOS, named pipes on Windows, empty and explicit endpoint lists, descendant requests. |
| Environment and lifecycle | Missing/filtered environment name when Cageforge made the decision, working directory, stream and wait failures, backend-supported limits, timeout, caller cancellation, child exit/signal, secondary cleanup and unavailable trace. |
| Native evidence | Linux helper/namespace setup and errno; macOS Seatbelt and runtime-root preflight; Windows setup, ACL/token/job or loader failure with Win32/NTSTATUS where observed. Exercise an opaque native error on each OS. No invented limit, event, or collector for a platform that lacks one. |

Verify using the normal public entry points:

- Rust tests cover each classifier, preservation of the typed cause, builds
  with and without config, provenance through composition and fallback for
  missing context. A coverage guard must flag newly added capabilities or error
  variants without a mapping or an explicitly reviewed generic classification.
- On Linux, macOS and Windows run real native suites for allowed and denied
  operations, startup, descendants and cleanup. Include an ordinary nonzero
  child exit, an optional denial followed by success, an unknown object, and
  several observed denials with only one or no established cause. Distinguish a
  backend enforcement regression from a diagnostic assertion failure.
- Snapshot the public CLI in both formats. Compare stdout, stderr and status
  separately. Use named per-scenario fixtures; normalize only unstable test
  roots, run IDs, PIDs and timestamps. Preserve path syntax, native codes,
  escaping, role, order of causes and rule source. Parse each JSON record and
  compare semantic fields with Rust; raw snapshot equality alone is insufficient.
- Run equivalent scenarios through an installed Python binding and the JVM
  public API. Assert existing exception types and attributes, report fields,
  cause chains, English messages, and JSON parity with the same Rust fixtures.
  Include each OS's native failure through both bindings. A classifier mock
  or cross-compile alone cannot satisfy the native gate.
- Exercise disabled/unavailable tracing, trace truncation and sink failure,
  parallel runs, confidential input redaction and non-English native messages.
  A successful program must keep its stdout, stderr and status in every mode.
