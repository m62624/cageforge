# Specification 0026: Structured Diagnostics

Structured reports describe public failures from profile loading through process cleanup. Traces add bounded observations when the host requests them.

- Keep the typed failure and its causes. Use stable categories independently of message language.
- Redact input values and distinguish observed events from causal evidence.
- Preserve the command's exit status and standard streams when diagnostics fail.

**Find a cause.** [Read a failure](#reading-a-failure) · [Record a live trace](#recording-a-live-trace) · [Check Windows audits](#windows-diagnostic-auditing) · [Interpret events](#evidence-and-advice)

**Integrate reports.** [Configuration](#configuration-boundary) · [Native failures](#native-boundary) · [Typed causes](#portable-report-and-typed-causes) · [CLI](#cli-rendering) · [Bindings](#binding-contract) · [Trace limits](#trace-contract)

See the [diagnostic code list](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/diagnostic-codes.md)
for individual errors.

| File or module | Responsibility |
| --- | --- |
| [`cageforge-backend-api/report.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/src/report.rs) | Versioned report |
| [`cageforge-backend-api/trace.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/src/trace.rs) | Trace events and limits |
| [`cageforge-config/diagnostics.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/src/diagnostics.rs) | Source evidence |
| [`cageforge/journal.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge/src/journal.rs) | Live JSONL delivery |
| [`cageforge-cli/presentation.rs`](https://github.com/m62624/cageforge/blob/main/crates/cageforge-cli/src/presentation.rs) | Human and JSON rendering |

## Reading a failure

Check the reported stage and code first. For a profile error, inspect the
field and source location if present. Use `explain` to review the effective
policy. For a preparation error, run `doctor` to check the host and `check`
to test the policy without starting the program.

If the program ran, check its exit status and stderr. A search that found
no matches can return a nonzero status even when the file was readable.
A denied operation in a trace may be an optional probe. It does not prove
that the program needs more access.

Use `--diagnostic-file PATH` if you need to separate reports from the
program's own stderr. A program can print text that looks like a report.
With `--diagnostic-format json`, read one JSON object per line. A launch
warning can precede the report or trace. Check the report's code and stage.

## Recording a live trace

Use a live log to inspect a long-running command. Store it in a private
directory outside the writable workspace. It can contain file paths and
network addresses. Cageforge appends records without a file size limit.
Use a new path for each run or arrange log rotation in the host.

| Host | Append events as JSON Lines |
| --- | --- |
| CLI | Add `--diagnostic-log PATH` before `run`. |
| Rust | Use `let journal = TraceJournal::open(path)?`, then `command.spawn_with_journal(journal)?` or `request.spawn_with_journal(grant, journal)?`. |
| Python | Call `session.command(argv).spawn(diagnostic_log=path)`. |
| Java or Kotlin | Call `session.command(argv).spawn(path)`. |

In Rust you can also call `launch_with_journal(journal)?` on an
`AuthorizedLaunch`. A successful wait drains the journal. Each journal
covers one command, including when it runs in a [session](0018-cageforge-facade.md#session-lifetime).

Group lines by `run_id` and use `sequence` for delivery order.
A `dropped` record counts events the writer missed. The program keeps
running. For a separate final report, use `--diagnostic-trace=full` with
`--diagnostic-file PATH`. Choose a different, unused file.

On Linux, supervised commands can report file opens and socket calls.
On macOS, the system log can report Seatbelt denials. A successful open
does not produce a denial. See [trace coverage](#trace-contract) for
collection limits and [Windows auditing](#windows-diagnostic-auditing)
for file and connection evidence.

## Windows diagnostic auditing

Use `--diagnostic-trace=full` before `run`. To include events from the
Windows Security log, enable the policies for the events you need.

| Event | What it shows | Audit policy | Enable |
| --- | --- | --- | --- |
| 4656 | Denied file open | File System + Handle Manipulation | Failure |
| 4663 | File read | File System | Success |
| 5157 | Blocked connection | Filtering Platform Connection | Failure |

For 4656 and 4663, also add an audit entry (SACL) to the file or folder.
The host needs permission to read the Security log. Cageforge setup
leaves these settings unchanged.

As an administrator, press `Win+R`, enter `secpol.msc` and press Enter.
Open the following path.

`Advanced Audit Policy Configuration\System Audit Policies\Object Access`

Open each policy you need. Record its current settings. Select
`Configure the following audit events`, then the setting for each event.
Keep any existing selections. Select OK. On a managed computer,
check with the administrator who controls Group Policy.

### Windows file access auditing

For denied file handle requests (4656), select Failure in both
`Audit File System` and `Audit Handle Manipulation`. With file auditing
alone, Windows can deny the open without recording event 4656.

For successful reads or directory listings (4663), select Success in
`Audit File System`. You can leave Success off in `Audit Handle Manipulation`.

In File Explorer, right-click the file or folder. Open the following path.

`Properties / Security / Advanced / Auditing / Add / Select a principal`

Choose the sandbox account for the command. Disabled and Proxy use the
offline account (`CgfOff_` prefix).
Direct uses the online account (`CgfOn_` prefix). If the same profile permits
it, run `whoami.exe /user` in the sandbox to identify the account.

Under `Type`, select Fail for denied requests, Success for reads or All for both.
Under advanced permissions, select `List folder / read data`.
Limit the entry to the object under investigation. Leave access permissions
unchanged. The file audit report shows counts without file names.
The Kernel-File service can show paths and open results even when
file auditing is off.

### Outbound connection denials

In `Audit Filtering Platform Connection`, select Failure. Cageforge uses
event 5157 to show outbound connections that Windows Filtering Platform
blocked. This check needs no file audit entry.

Check the destination IP address, port, protocol and filter ID. If the
program uses a proxy, the address can belong to that proxy. A refused
connection or an unreachable server can fail without a 5157 event.
A block on the receiving side of a loopback connection can also leave
the outbound trace empty.

### Checking Windows audit results

Repeat the command with `--diagnostic-trace=full`. Check the trace for
file access counts and blocked destinations. In Event Viewer, open
`Windows Logs / Security` and filter by event ID and time.

For live events, use `--diagnostic-log PATH`. To save a JSON report, add
`--diagnostic-format json --diagnostic-file trace.json` before `run`
and choose a new file for each run. Keep logs and reports outside
directories the program can change.

If no events appear, check Security log access and the effective audit
policy for the account. For files, check the audit entry too.
`delivery_timed_out` means the wait ended before a matching event arrived.
An empty result does not prove that Windows allowed access.

Cageforge saves the log position before a traced ACL command starts.
If Windows invalidates a read, Cageforge retries it once from the last
confirmed position. The command runs only once and keeps its exit status.
If recovery fails, the report keeps the Win32 error and earlier observations.
In a live log, `windows_audit_unavailable` identifies the affected
`event_id` and `win32_error`. Other streams can continue.

After a temporary check, remove only the audit entries you added and
restore the previous policy settings.

### Windows audit fields

For a profile that specifies a command, run the following in PowerShell.
Replace `trace.json` with an unused path in a private directory.

```powershell
cageforge-cli --diagnostic-trace=full --diagnostic-format json --diagnostic-file trace.json run --config sandbox.toml
```

| Trace field | What to check |
| --- | --- |
| `windows_file_audit_policy` | Success and failure settings for file access |
| `windows_handle_manipulation_audit_policy` | Check Failure if 4656 is missing |
| `windows_file_audit` | `denied_requests` for [4656](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4656) and `read_accesses` for [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663) |
| `windows_filtering_platform_connection_audit_policy` | Failure setting for blocked connections |
| `windows_network_audit` | Delivery and lookup status for [5157](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5157) |
| `windows_security_5157` on each `windows_outbound_connection` event | `destination_address`, `destination_port`, `protocol` and `filter_id` |

A policy with `status = "unavailable"` reports the query error in `win32_code`.
In either event lookup, `win32_error` indicates a query failure. Check
`additional_records` for results beyond the 32-record limit. Protocol 6 is
TCP and protocol 17 is UDP. The filter ID alone cannot identify a Cageforge
rule. See the
[trace contract](#trace-contract) for timing and attribution.

The system access control list (SACL) on the file must match the sandbox
account, access type and outcome. If a denied open is missing, verify
Failure in both file and handle policies. Successful handle auditing can
add unrelated records.

In Rust, use `details.accounts().offline_name()` or
`details.accounts().online_name()` from the verified setup.
See the File System and Handle Manipulation sections of Microsoft's
[advanced audit policy guide](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration).
Microsoft also explains how to configure
[object audit entries](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/apply-a-basic-audit-policy-on-a-file-or-folder)
and [connection auditing](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-filtering-platform-connection).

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
before process creation. On macOS, the backend checks absolute programs
outside the fixed system runtime against effective read access. A denied
program returns `ProgramRequiresRead` before launch. The CLI, Rust facade and
host-language adapters may wrap the typed native cause in a source-aware
diagnostic, but must retain the original typed error for programmatic
inspection.

A [private Linux display](0014-linux-backend-implementation.md#private-display-boundary)
requires offline or proxied networking without external local IPC. Policy validation
distinguishes `linux_gui_network_conflict` from `linux_gui_ipc_conflict`.
A direct request on another OS reports `backend_unsupported_capability`
for `platforms.linux.gui.mode`. A Linux profile block stays inactive there.

On Linux, `check()` prepares the selected protocols and viewer without
opening a visible window. Keep preparation failures, loss of a display
channel and an application's exit status distinct. Reports can show the
requested mode and protocol names. Never include X11 cookies, descriptor
numbers, frame contents, keystrokes or private environment values.

The portable `cageforge-backend-api` crate defines the minimal
`BackendDiagnostic` trait and `BackendDiagnosticMetadata` value used by
adapters. Each native backend implements that trait for its own public typed
errors and owns the mapping of platform-specific variants to stable codes and
portable fields. A caller using a native backend crate directly can inspect
the complete OS-specific error and optionally call the trait method; the
facade delegates to the selected backend's `diagnostic_for`. The backend
searches the whole source chain in operation order. For example, if account
verification failed during a group lookup, the report names verification
first and keeps the lookup as its cause. The facade handles shared contract
and resource errors and adds any available profile context.

The short metadata code can describe a family such as `windows_native_error`
while the full report identifies the operation. Calling `diagnostic_report`
on the selected error preserves details such as OS status and nested causes.
Wrapping a native error in a runtime input or launch error preserves its
typed cause. A report for the wrapper retains the helper failure or the
primary execution error and any related failures in their original order.

## Portable report and typed causes

The facade exposes an owned, inspectable diagnostic report. The portable
category identifies the class of failure, the stable detailed code identifies
the condition, and the original cause remains available separately. For
example, a native program-read preflight failure on macOS has category
`policy_denied` and code `macos_program_requires_read`. A native spawn failure
with only an OS status has category `launch`; the status alone does not
identify a policy rule.

Each domain or backend owns its error classification. Adapters share that
mapping rather than interpreting error messages. Portable decisions use
extensible Rust enums and stable wire strings; platform-specific facts use
typed optional fields. OS-specific dependencies remain behind the existing
platform boundaries.

Rust result types, concrete native enums and `Error::source()` chains remain
available. An existing dynamic boundary may box a typed source, but a
string or bare dynamic error is not the portable diagnostic contract.
Configuration classification belongs to `cageforge-config`, composition
classification to the policy composer, and native status classification to
the backend. The portable runtime report is available without the optional
config feature. The existing `ConfigDiagnostic::to_json()` shape is unchanged.

The public report uses the following version-one envelope. The
[diagnostic code registry](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/diagnostic-codes.md)
documents codes, category, producing stage, and supported optional fields. The
registry defines the meaning of existing and new codes. Existing code strings
retain their meaning. Bindings accept unknown detailed codes and future optional fields.

| Field | Contract |
|---|---|
| `schema_version`, `category`, `code`, `severity`, `message`, `stage` | Required. Version is integer 1. Cageforge-authored messages and hints are English. Use a stable category from configuration, composition, permission, policy_denied, unsupported, setup, launch, runtime, limit, timeout, stream, cleanup or internal. Stage identifies where the failure surfaced, e.g. config_load, compose, authorize, prepare, spawn, run, wait, cleanup. Preserve finer distinctions with detailed codes. |
| `platform`, `operation`, `resource` | Native platform when relevant; concrete operation when known; typed resource kind and safe display value when known. Support paths, IPC endpoints, network destinations, environment names and limit names. An error may identify the operation without identifying its resource. |
| `profile`, `config_path`, `field`, `location`, `command` | Configuration and command context using the location conventions above. Command identifies the executable by default. Programmatic profiles can lack a source file. |
| `source_excerpt` | Optional bounded display of the original TOML line with a marker relative to the excerpt. Retain the full source location separately. Report the excerpt start column, marker column and length, and whether the text was redacted or truncated. Build the excerpt from the same source document, not a later file read. Default excerpts must not reveal arbitrary values, unknown keys, or credentials; preserve fixed public schema tokens and safe syntax, and mask other characters without shifting the marker. |
| `suggestion` | Optional public schema field name suggested for a parser-reported unknown field. It is emitted only for a unique one-edit match among the parser's expected fields, checked against the generated schema. It is advisory, not a configuration rewrite. Never include the unknown key or arbitrary values. |
| `decision_source`, `authority`, `rule`, `hint` | Distinguish Cageforge policy, explicit owner decision, OS, child and unknown. Attribute a rule only to an actual decision. If known, identify the contributing layer, profile, rule and source location of the effective constraint. Identify who controls it. Provide an actionable hint only when supported by that evidence and authority. |
| `native` | Optional list of typed native facts with a namespace, numeric or symbolic code and optional API name. Keep errno, Win32, NTSTATUS, HRESULT and signals distinct. Keep NetAPI status and process exit codes distinct as well. If a typed result supplies a numeric status without its namespace, preserve it as `unclassified` rather than guessing a namespace. Use unsigned 32-bit numbers for Windows status bit patterns. Preserve both codes only when the mapping was observed. Keep any OS-provided text marked as native detail; classification and English summary must work under a non-English OS locale. |
| `workload_state` | For execution failures distinguish not_created, created, user_code_started and unknown. A process handle demonstrates creation; a loader failure or absent report alone cannot establish entry into user code. |
| `causes` | Optional bounded ordered list of classified causal summaries (category, detailed code and safe English message), separate from secondary errors. Rust retains the original typed source chain. |
| `related`, `trace` | Optional ordered secondary diagnostics and bounded observations. Each related entry is a complete report, not another cause of the primary failure; retain repeated codes separately. A cleanup or trace failure must preserve the primary error. Omit unavailable optional fields. Never populate a fabricated path, location, process, owner or rule. |
| `causes_dropped`, `related_dropped` | Optional positive counts of omitted entries when the corresponding list is bounded. |

## Evidence and advice

- A confirmed policy decision identifies the effective rule and deciding
  layer where available. Package requests, inherited ceilings, explicit
  denials, owner rejection, expired requests, missing grants and unsupported
  capabilities are distinct. An outer owner's decision cannot be replaced
  by a child-profile edit.
- An OS denial associated with an observed call retains only the operation,
  resource and status actually established. An event is causal only when
  the decision or its propagation to the failed operation is established.
  Temporal proximity alone does not establish causality.
- A report with only a final status identifies the failed stage and the
  missing evidence. Permission guidance requires a confirmed authorization
  cause and known owner authority. A generic access denial does not justify
  widening policy or administrative privileges.
- Child exit codes, signals and stderr retain their process-result semantics.
  An optional denied operation followed by successful completion is not a
  Cageforge failure and does not produce a grant hint. Child-authored text
  retains its original language and remains untrusted.
- Launch, workload and teardown outcomes are distinct. A sole teardown
  failure is primary and retains the known child outcome. Concurrent or
  subsequent cleanup failures are related to the existing primary failure.
  Collector failure alone does not convert child success into policy denial.

An interface chooses a recovery action from the typed failure and the
user's selected source. The native report can stand alone in a library.
For example, `windows_setup_project_cleanup` identifies an operation.
Only the `windows_project_unknown` cause justifies suggesting a lookup
with `WindowsSetup.stats()` or `cageforge-cli setup stats`. If the journal
is busy, keep it and retry after the active operation finishes.

## CLI rendering

The root `--help` and the full [offline guide](0019-cageforge-cli.md#offline-manual)
list the global diagnostics once. `--diagnostic-format`, `--diagnostic-file`,
`--diagnostic-log`, `--diagnostic-trace`, `--color` and the Windows
`--acl-warning` work before or after subcommands. Keep inherited options
specific to a command, such as `helpers --directory`, in its own help.
Human output and automatic color are the defaults. Arguments after `--`
belong to the child.

Usage errors return 2 and report `cli_usage_error`. Honor valid diagnostic
options before the child argument boundary. Point to the closest recognized
command's help or a specific correction. For example, `--profile` without
a file needs `--config PATH` or `CAGEFORGE_CONFIG`. An unknown example needs
`manual examples`. An unknown profile in a file retains its configuration
diagnostic. Never interpolate rejected arguments in usage hints. In JSON
mode, preserve structured fields and omit human text outside the record.

Help, version, [TOML examples](0019-cageforge-cli.md#toml-examples), schema
and permission listings keep their output separate from reports. Child
streams and exit codes retain their original semantics.

Cageforge emits a concise English report, with known resource, policy origin
or OS code and evidence-backed action when available. JSON mode emits one
complete report per failed command or one trace per completed traced command.
Reports and traces default to stderr; the optional diagnostic file is a
separate, uncolored sink created when diagnostics are emitted. An existing
file is not truncated or appended to. A file delivery failure emits a warning
on stderr and preserves the operation result; the record is not redirected
to the child's streams. Interactive preflight prompts stay on stderr, not in
the diagnostic file. Native helper stderr retains its non-authoritative
message semantics. A separate file therefore isolates CLI-owned diagnostic
records, not arbitrary helper output or terminal prompts.

Human terminal styling distinguishes informational headers and started stages
(cyan), warnings and approval questions (orange), errors (red), and successful
operations (green); details use the default color. A nonzero workload exit
or signal is a child result rather than a Cageforge failure. Auto colors only
supported terminals and honors `NO_COLOR`; always explicitly forces color
and never disables it. JSON, schema, diagnostic files and tabular permission
lists are uncolored. The CLI styles its own messages and preserves the
child's stream routing. Without a dedicated sink, a merged transcript
can contain child stderr.

Existing helper and elevated-setup wire protocols retain their structured
channels and framing. Human/JSON rendering belongs to the user-facing
boundary. Never recover structured facts from a helper's console.

### Installation warnings

[CLI installation checks](0019-cageforge-cli.md#cli-installations) use the
same diagnostic destination and color rules as other CLI warnings. In JSON
each warning carries `severity`, `code` and `message`. Keep the usual output
of `doctor` on stdout. Report independent backend failures even when the
installation check has already issued a warning.

| Code | Meaning |
| --- | --- |
| `cli_shadowed` | The first CLI in the current `PATH` has a confirmed older version than another copy. |
| `cli_duplicate` | Multiple copies or names exist. A repeated path alone is insufficient. |
| `cli_ownership_conflict` | File identity or version disagrees with installer records, or ownership is disputed. |
| `cli_stale_path` | An installation record points to a missing file or the terminal has an outdated `PATH`. |
| `cli_scan_incomplete` | An inaccessible or unsafe location prevents a complete local check. |

Use full paths for the relevant files and escape control characters.
Use `Unknown` for unverified versions. Omit unrelated search paths,
environment values, credentials and receipt contents. The Windows ACL
warning setting does not suppress these diagnostics.

## Binding contract

Rust callers can inspect the report, render English text or serialize it.
Python raises `CageforgeConfigurationError` for configuration failures and
`CageforgeLaunchError` for source-aware native launch failures. Java raises
`CageforgeConfigurationException` and `CageforgeLaunchException` respectively.
When a report is present, exception accessors use its exact code and category.
The same rule applies to commands with no TOML source. Keep the exception
hierarchy, constructors, cause and available source fields. Use a generic
code only when no detailed report is available.

The common exception base exposes the report through typed accessors or a
documented read-only data object and a lossless JSON view. This contract
covers launch, configuration, permission, escalation/store, setup, process
and stream failures, including paths without source metadata. Python stubs
and the JVM public API describe this interface. Missing fields, nested causes
and unsigned native codes retain their meaning across FFI. Native codes and
logical fields match the Rust and CLI report.

Human display remains usable for an uncaught exception. Panics, opaque
string-only conversion, raw stderr, sentinel success values and
locale-dependent parsing are not part of the FFI error protocol.

The [Windows command policy](0023-local-ipc-capability.md#windows-command-policy)
specifies the diagnostic code and owner guidance for that platform's
unsupported strict launch.

## Trace contract

See [live logging](#recording-a-live-trace) and [Windows audit settings](#windows-diagnostic-auditing).

Ordinary reports may include a short causal chain. Detailed tracing is
explicit opt-in through the library API or CLI `--diagnostic-trace`.
A failed operation includes its bounded trace summary in the report;
a successful operation may deliver a trace through a caller-selected sink.

A trace identifies the backend, available collectors, execution correlation,
and, when known, the associated process or descendant, operation, safe resource,
outcome and evidence origin. Events distinguish a confirmed cause, an
observation and unknown causal attribution. Missing, unavailable or
unauthorized collectors and dropped or truncated events are explicit. Event
counts, memory and serialized bytes are bounded. Concurrent executions remain
separate, including across process identifier reuse.

Lifecycle events and native-operation observations are distinct. A platform
without a native-operation collector reports it as unavailable; lifecycle
events do not imply native observation or identify a particular denied
operation. For a native command result, `workload_exit` records the code or
signal and `exit_status_source` identifies its source. A confirmed stop
without a native status records `workload_terminated` with no code, signal or
status source. A launcher exit status alone cannot establish that the
requested program entered user code.

The optional `TraceSink` receives typed observations independently of the final
report budget. Rust `TraceJournal`, CLI `--diagnostic-log PATH`, Python
`diagnostic_log` and JVM `diagnosticLog` use the same writer to append JSON Lines to a local
regular file. Each record carries `schema_version`, `run_id`, `sequence`, and
`type`. Event records contain `event`; loss records contain `count`. The
writer assigns sequence numbers in delivery order within a run. Producers use
a nonblocking queue of 256 events per journal. The file has no Cageforge size limit. The writer periodically flushes and drains on
orderly shutdown. A log delivery error is separate from the workload result.
The bounded final report and human presentation remain independently selectable.
CLI help describes the host collector. A human trace for a selected backend
includes its coverage in the full output and in a compact failure report.

Every event identifies its domain in `kind` as `lifecycle`, `filesystem`, or
`network`. On supported GNU/Linux native ABIs, a supervised traced workload
can report `openat`, `openat2`, `connect`, addressed `sendto`, and unsuccessful
`socket` creation. The helper samples arguments at entry and the native result
at exit. The requested pathname can be relative to the reported directory
descriptor. Unreadable or undecodable arguments may omit the target. A
nonblocking connect in progress does not establish connection success.
Collection finishes on a normal helper status report. Tracing is opt-in,
bounded per execution and independent of the authorization decision.

On macOS, `macos_sandbox_denial` records contain `pid`, the native `action`
and an optional `target`. The event's `kind` distinguishes file and network
operations. These are observations of denials reported for the inherited
command profile. A successful file open does not create a denial. The host
reads the unified log under its existing user identity. If the stream cannot be
read, `macos_sandbox_log_unavailable` describes the loss of that source.

Windows ACL setup installs an on-demand Kernel-File service for the installation owner. A traced run can stream file opens from the command and verified descendants to JSONL, including the path and completion NTSTATUS. Paths on mapped local volumes use drive letters. Other paths retain their native spelling. Short-lived descendants can exit before attribution. Ordinary runs leave the service idle. Setup uninstall removes the service and its executable.

The Windows collector may query existing Security records for a completed
process. Event 4656 with the failure keyword records a denied file-object
handle request. Event 4663 with the ReadData/ListDirectory access bit records
use of that right on a file-system object. The trace omits object names.
Neither event establishes why the process exited. On Windows the trace and
prelaunch support report expose the system File System and Handle Manipulation
audit subcategories in `windows_file_audit_policy` and
`windows_handle_manipulation_audit_policy`. Each reports its success and
failure flags or its own Win32 query error. With failure auditing disabled,
handle denials may be absent even when the process receives access denied;
per-user policy and the object audit entries also affect coverage.

The file subscription reads the initial results and waits for notifications of
matching records for the completed process lifetime. It returns the first
available batch. If no match arrives within the two-second delivery window,
`delivery_timed_out` is true. Later records may still appear. An incomplete
lookup preserves its Win32 status and any observations already obtained.
A capped lookup indicates when additional records exist.

An outbound Windows Filtering Platform block is an observed failed connection.
Security event 5157 must match the held workload process ID, its lifetime and
the outbound direction. Each delivered record retains the numerical destination
IP address, port, IP protocol number and run-time filter ID. Multiple records
remain separate, including repeats. The network subscription drains existing
records and accepts subsequent notifications until its delivery window or scan
limit. The trace reports native overflow, delivery timeout and query errors
independently of the workload outcome. System Filtering Platform Connection
audit flags are reported separately from file audit flags. A filter ID alone
does not establish who owns the filter or why the workload exited.

Default reports exclude environment values, credentials, pipe payloads,
file contents, raw command arguments and raw traces. Human output escapes
control characters. Enabling diagnostics does not change grants, execution
identity, host audit policy, sandbox settings or retry behavior. The original
result is preserved if the diagnostic sink fails.

## Diagnostic scope

The [capability diagnostic matrix](https://github.com/m62624/cageforge/blob/main/crates/cageforge-backend-api/capability-diagnostic-matrix.md)
defines the portable negotiation contract for each `BackendCapability`,
including unsupported combinations and capabilities delegated to an external
owner. An unsupported operation has an explicit classification; absence
of native evidence does not imply a policy denial.

The diagnostic contract covers failures throughout the public API:

| Domain | Report semantics |
|---|---|
| Configuration and composition | Input and source context, portable validation, composition conflicts and effective policy provenance where known. |
| Permissions and setup | Permission-store, authorization, unsupported-capability and initialization failures, with the known authority or setup context. |
| Filesystem and execution | Preparation, process creation and resource failures, distinguishing observed facts from inferred causes. |
| Network and local IPC | Operation, resource and decision provenance when established, without attributing an unconfirmed rule. |
| Environment and lifecycle | Working directory, streams, limits, timeout, cancellation, process results and independent cleanup failures. |
| Native evidence | Typed native statuses and confirmed facts; when unavailable, the corresponding optional fields are absent. |

Each error variant has a stable classification or a documented generic
fallback. A newly supported operation or capability retains the same
diagnostic semantics across the Rust API, CLI and bindings.

## Native helper distribution

Use stable `helper_*` diagnostic codes for missing components, unsafe paths,
untrusted sets, integrity errors, incompatible versions and targets, interrupted
updates and acquisition failures. Report the preparation stage. Human and
JSON output share the same `message` and `hint`. A CLI hint may include a
repair command for a managed cache if this build supports that source.
For an explicit directory, check its files and trusted manifest instead.
A diagnostic never downloads, replaces or executes a helper.
See the [resource lifecycle](0027-native-helper-distribution.md).
