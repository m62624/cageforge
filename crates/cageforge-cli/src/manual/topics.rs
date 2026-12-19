// SPDX-License-Identifier: Apache-2.0

//! Generated from the specifications by ci/cli-manual.py --write.

pub(super) const TOPICS: &[(&str, &str)] = &[
    // 0009 - Choosing a profile
    (
        "PROFILES",
        r#"If you supply only a command, cageforge-cli run -- PROGRAM uses the built-in
read-only profile. Select another with --preset NAME. The CLI never searches
the project for configuration files.

Point --config PATH at a trusted TOML file. You can set CAGEFORGE_CONFIG
instead. A command-line path takes priority. Select a profile with
--profile NAME. If you omit the name, the file must set default_profile.

A file supplies the entire policy. You cannot combine it with a preset,
additional paths, network destinations or environment overrides on the
command line. This also applies when CAGEFORGE_CONFIG selects the file.

Use cageforge-cli schema to get the JSON Schema for your installed version.
Check field names against it. A matching schema does not guarantee that the
host can enforce the selected policy."#,
    ),
    // 0019 - Built-in profiles
    (
        "BUILT-IN PROFILES",
        r#"Run profile list to see the names and profile show rust to inspect a policy.
Save the exact TOML with profile export rust. Edit the saved file and pass
it with --config. The exported file has its own default profile.

All presets start offline. minimal reads the platform runtime and starts in
its system directory. read-only also reads the workspace. workspace allows
edits while protecting Git metadata. build grants writes in dist and rust in
target. Create output directories before launch. python disables bytecode
writes, node disables its compile cache and rust sets Cargo offline. These
three include a default program. They do not discover language installations
or grant access to home directories.

Repeat --read PATH and --write PATH to add paths. Relative paths use the
workspace and cannot contain parent traversal. Use --net HOST to allow a
destination through the restricted gateway. Use --env NAME=VALUE for a
variable. Command-line values may be visible to other processes. Avoid
secrets. A file-based policy is required for explicit denies and approval."#,
    ),
    // 0019 - Inspecting a launch
    (
        "INSPECTION",
        r#"Use explain with the same profile and argv as run to see the selected
program, directories, environment mode, stdin, approval and access rules.
Argument and environment values stay hidden. Paths, domains and the program
name remain visible. A policy preview cannot predict every native denial.

Use check to resolve the inputs and attempt native preparation. A policy
without a program uses a system program as a probe. Neither command runs the
requested workload, opens the grant store or asks for approval. Omit
--approve and --permission-store. A successful check cannot guarantee that a
later launch will succeed.

Run doctor to check backend resources on this host. Optional capabilities
are reported separately. Review them for the profile you intend to run."#,
    ),
    // 0008 - Program and arguments
    (
        "ARGUMENTS",
        r#"Pass the program and its arguments after --. Quote each argument for your
terminal. Cageforge passes the resulting values to the program without
another round of shell expansion.

Omit the program to run the command defined in the profile. An explicit
program replaces that command and its arguments. The profile still controls
the working directory, environment and timeout.

The CLI passes its input to the child by default. To give the child EOF, set
stdin = "null" in the profile's command.stdio table. This also applies after
--. You can still answer approval prompts. The CLI forwards stdout and
stderr to its own streams. Use a binding or the Rust API for separate pipes."#,
    ),
    // 0006 - Checking access
    (
        "ACCESS",
        r#"Check the selected profile before you approve a command. Include the
program, its runtime files and the directories it must use. Grant write
access only where it must change files. A deny rule takes priority over an
allow rule. A restricted profile protects .git from writes by default.

Check network destinations and ports separately from local IPC. Turning off
IP networking alone does not determine which local services a command can
reach."#,
    ),
    // 0014 - First run
    #[cfg(target_os = "linux")]
    (
        "LINUX",
        r#"Use a CLI with bundled Bubblewrap or install a compatible bwrap on the host.
If launch fails, check the reported operation. The host must allow the
sandbox to create namespaces, mount procfs and drop capabilities. WSL1 lacks
the required isolation."#,
    ),
    // 0017 - First run
    #[cfg(target_os = "macos")]
    (
        "MACOS",
        r#"Run the CLI as your regular user. It starts a temporary launchd service to
supervise the command and its descendants. No administrator installation is
required. If launch fails, check that /usr/bin/sandbox-exec is available and
the system accepts the Seatbelt profile."#,
    ),
    // 0016 - First run
    #[cfg(target_os = "windows")]
    (
        "WINDOWS",
        r#"Run cageforge-cli setup install once. Check the administrator prompt before
approving it. This creates or repairs the sandbox accounts, file
permissions, firewall rules, protected resources and installation marker.
Use cageforge-cli setup status to check the result.

A normal run verifies the installation without requesting elevation. If it
is missing or stale, run the install command again. The terminal shows this
instruction on failure. JSON output keeps the typed error.

After all sandbox processes and backends stop, use
cageforge-cli setup uninstall to remove Cageforge-owned resources. This
leaves the CLI executable in place.

Direct and proxy networking require a compatible process security
environment (PSEC). If the host reports windows_psec_unavailable, choose a
compatible host or an offline profile if the task needs no network."#,
    ),
    // 0023 - Linux sockets
    #[cfg(target_os = "linux")]
    (
        "LOCAL SOCKETS",
        r#"For local services, name the exact absolute Unix socket path in your
profile. An offline profile with socket grants needs Landlock ABI 9 or later
with pathname socket enforcement. If this support is unavailable, use a
compatible kernel. Do not enable network access as a workaround."#,
    ),
    // 0023 - macOS sockets
    #[cfg(target_os = "macos")]
    (
        "LOCAL SOCKETS",
        r#"For local services, name the exact absolute Unix socket path in your
profile. Seatbelt checks the pathname. Access to the containing directory
alone does not authorize a socket connection."#,
    ),
    // 0023 - Windows pipes
    #[cfg(target_os = "windows")]
    (
        "NAMED PIPES",
        r#"With built-in profiles, --windows-os-pipes explicitly delegates named pipes
to the Windows token and pipe ACLs. Strict mode remains the default. A
networked command also needs --windows-os-sockets to delegate pathname
sockets to Windows. The latter option requires --net. Neither option can
change a file-based profile.

The default strict mode blocks launch when the host cannot isolate named
pipes. Only the policy owner can select
windows_named_pipe_mode = "os_policy". That mode permits any pipe the
sandbox token can open under Windows permissions. It cannot enforce a list
of approved pipe names. Disabling IP networking does not close pipes."#,
    ),
    // 0024 - Loading programs
    #[cfg(target_os = "macos")]
    (
        "EXECUTABLE ROOTS",
        r#"If a program outside the system runtime fails with
ProgramRequiresExecutableRoot, check its absolute path. The profile must
allow reads and include its runtime directory in runtime.executable_roots.
Choose a directory that exists and has no symlinked ancestors. A mapping
grant alone does not grant permission to read or write the files."#,
    ),
    // 0019 - Approval
    (
        "APPROVAL",
        r#"A profile with approval.mode = "preflight" requires approval before launch.
Review the request at the terminal. Without a saved grant or a terminal, the
CLI refuses the request unless a trusted host supplies --approve. This
option cannot expand the profile. Only a profile with persistent approval
saves the grant for later runs. The CLI supports disabled and preflight. Use
a host integration for on-demand requests."#,
    ),
    // 0022 - CLI grants
    (
        "PERSISTENT GRANTS",
        r#"Use permissions list to inspect saved approvals. Pass its cursor to --cursor
for the next page. If the store changes, restart at the first page. Use an
absolute --permission-store PATH to override the current user's native
store.

Use permissions revoke --id GRANT_ID to remove one approval. Use
permissions revoke-all --yes to clear all saved approvals. Revocation
affects future runs. It does not stop a running process."#,
    ),
    // 0022 - Linux store
    #[cfg(target_os = "linux")]
    (
        "FILES",
        r#"The default file is $XDG_STATE_HOME/cageforge/permissions.json. If
XDG_STATE_HOME is empty or unset, the CLI uses
$HOME/.local/state/cageforge/permissions.json."#,
    ),
    // 0022 - macOS store
    #[cfg(target_os = "macos")]
    (
        "FILES",
        r#"The default file is
$HOME/Library/Application Support/cageforge/permissions.json. Quote this
path if you pass it to a shell."#,
    ),
    // 0022 - Windows store
    #[cfg(target_os = "windows")]
    (
        "FILES",
        r#"The default file is %LOCALAPPDATA%\cageforge\permissions.json. In
PowerShell, use $env:LOCALAPPDATA to find the parent directory."#,
    ),
    // 0019 - Diagnostic options
    (
        "DIAGNOSTICS",
        r#"Use --diagnostic-format json to parse a report. By default, reports go to
stderr. Use --diagnostic-file PATH to create a separate, uncolored file when
output is available. An existing file is never overwritten. A delivery
failure produces a warning on stderr and preserves the command result.

Use --diagnostic-trace for the stages leading to a failure. Use
--diagnostic-trace=full for a complete trace even on success. A nonzero
child exit alone does not trigger a compact human trace. JSON tracing
includes recorded events for both outcomes. Use --diagnostic-log PATH to
append live events as JSON Lines."#,
    ),
    // 0026 - Reading a failure
    (
        "TROUBLESHOOTING",
        r#"Check the reported stage and code first. For a profile error, inspect the
field and source location if present. For a launch error, check the host
requirements before changing the profile. A denied operation in a trace may
be an optional probe. It does not prove that the program needs more access.

Use --diagnostic-file PATH if you need to separate reports from the
program's own stderr. A program can print text that looks like a report.
Read the code and stage from the separate JSON report in automation."#,
    ),
    // 0019 - Resource and compatibility boundary
    (
        "LIMITS",
        r#"The default command timeout is 300 seconds. To set a different limit, use
mode = "limit" and a positive milliseconds value in the profile's
command.timeout table. The approval timeout is separate.

The profile can limit elapsed time and bound gateway resources. It does not
set general CPU, memory, process, thread, disk, write or direct network
bandwidth quotas. A program can consume the resources its policy allows.

A command can fail if it depends on kernel drivers, raw devices, privileged
mounts, host IPC or paths outside the profile. Graphical applications also
need a compatible desktop."#,
    ),
    // 0019 - Exit status
    (
        "EXIT STATUS",
        r#"The CLI returns the program's numeric exit code on normal completion. It
returns 2 for usage, profile, approval and sandbox errors. The program
itself can also return 2. Use a separate diagnostic file to distinguish a
Cageforge report from child output. If no exit code is available, the CLI
returns 1."#,
    ),
];
