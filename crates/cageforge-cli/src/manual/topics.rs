// SPDX-License-Identifier: Apache-2.0

//! Generated from the specifications by ci/cli/cli-manual.py --write.

pub(super) const TOPICS: &[(&str, &str)] = &[
    // 0009 - Choosing a profile
    (
        "PROFILES",
        include_str!("../../assets/manual/0009-choosing-a-profile.txt"),
    ),
    // 0019 - Built-in profiles
    (
        "BUILT-IN PROFILES",
        include_str!("../../assets/manual/0019-built-in-profiles.txt"),
    ),
    // 0019 - Saved configurations
    (
        "SAVED CONFIGURATIONS",
        include_str!("../../assets/manual/0019-saved-configurations.txt"),
    ),
    // 0019 - Linux configuration directory
    #[cfg(target_os = "linux")]
    (
        "CONFIGURATION DIRECTORY",
        include_str!("../../assets/manual/0019-linux-configuration-directory.txt"),
    ),
    // 0019 - macOS configuration directory
    #[cfg(target_os = "macos")]
    (
        "CONFIGURATION DIRECTORY",
        include_str!("../../assets/manual/0019-macos-configuration-directory.txt"),
    ),
    // 0019 - Windows configuration directory
    #[cfg(target_os = "windows")]
    (
        "CONFIGURATION DIRECTORY",
        include_str!("../../assets/manual/0019-windows-configuration-directory.txt"),
    ),
    // 0027 - Managing helpers
    (
        "NATIVE HELPERS",
        include_str!("../../assets/manual/0027-managing-helpers.txt"),
    ),
    // 0027 - Using a separate directory
    (
        "CUSTOM HELPERS",
        include_str!("../../assets/manual/0027-using-a-separate-directory.txt"),
    ),
    // 0027 - Building trusted helpers
    (
        "SOURCE BUILDS",
        include_str!("../../assets/manual/0027-building-trusted-helpers.txt"),
    ),
    // 0027 - Repair and removal
    (
        "REPAIR AND REMOVAL",
        include_str!("../../assets/manual/0027-repair-and-removal.txt"),
    ),
    // 0027 - Linux helper directory
    #[cfg(target_os = "linux")]
    (
        "HELPER DIRECTORY",
        include_str!("../../assets/manual/0027-linux-helper-directory.txt"),
    ),
    // 0027 - macOS helper directory
    #[cfg(target_os = "macos")]
    (
        "HELPER DIRECTORY",
        include_str!("../../assets/manual/0027-macos-helper-directory.txt"),
    ),
    // 0027 - Windows helper directory
    #[cfg(target_os = "windows")]
    (
        "HELPER DIRECTORY",
        include_str!("../../assets/manual/0027-windows-helper-directory.txt"),
    ),
    // 0019 - Inspecting a launch
    (
        "INSPECTION",
        include_str!("../../assets/manual/0019-inspecting-a-launch.txt"),
    ),
    // 0008 - Program and arguments
    (
        "ARGUMENTS",
        include_str!("../../assets/manual/0008-program-and-arguments.txt"),
    ),
    // 0006 - Checking access
    (
        "ACCESS",
        include_str!("../../assets/manual/0006-checking-access.txt"),
    ),
    // 0014 - First run
    #[cfg(target_os = "linux")]
    (
        "LINUX",
        include_str!("../../assets/manual/0014-first-run.txt"),
    ),
    // 0017 - First run
    #[cfg(target_os = "macos")]
    (
        "MACOS",
        include_str!("../../assets/manual/0017-first-run.txt"),
    ),
    // 0016 - First run
    #[cfg(target_os = "windows")]
    (
        "WINDOWS",
        include_str!("../../assets/manual/0016-first-run.txt"),
    ),
    // 0023 - Linux sockets
    #[cfg(target_os = "linux")]
    (
        "LOCAL SOCKETS",
        include_str!("../../assets/manual/0023-linux-sockets.txt"),
    ),
    // 0023 - macOS sockets
    #[cfg(target_os = "macos")]
    (
        "LOCAL SOCKETS",
        include_str!("../../assets/manual/0023-macos-sockets.txt"),
    ),
    // 0023 - Windows pipes
    #[cfg(target_os = "windows")]
    (
        "NAMED PIPES",
        include_str!("../../assets/manual/0023-windows-pipes.txt"),
    ),
    // 0024 - Loading programs
    #[cfg(target_os = "macos")]
    (
        "EXECUTABLE ROOTS",
        include_str!("../../assets/manual/0024-loading-programs.txt"),
    ),
    // 0019 - Approval
    (
        "APPROVAL",
        include_str!("../../assets/manual/0019-approval.txt"),
    ),
    // 0022 - CLI grants
    (
        "PERSISTENT GRANTS",
        include_str!("../../assets/manual/0022-cli-grants.txt"),
    ),
    // 0022 - Linux store
    #[cfg(target_os = "linux")]
    (
        "FILES",
        include_str!("../../assets/manual/0022-linux-store.txt"),
    ),
    // 0022 - macOS store
    #[cfg(target_os = "macos")]
    (
        "FILES",
        include_str!("../../assets/manual/0022-macos-store.txt"),
    ),
    // 0022 - Windows store
    #[cfg(target_os = "windows")]
    (
        "FILES",
        include_str!("../../assets/manual/0022-windows-store.txt"),
    ),
    // 0019 - Diagnostic options
    (
        "DIAGNOSTICS",
        include_str!("../../assets/manual/0019-diagnostic-options.txt"),
    ),
    // 0026 - Reading a failure
    (
        "TROUBLESHOOTING",
        include_str!("../../assets/manual/0026-reading-a-failure.txt"),
    ),
    // 0026 - Windows diagnostic auditing
    #[cfg(target_os = "windows")]
    (
        "WINDOWS AUDITING",
        include_str!("../../assets/manual/0026-windows-diagnostic-auditing.txt"),
    ),
    // 0026 - Windows file access auditing
    #[cfg(target_os = "windows")]
    (
        "FILE AUDITING",
        include_str!("../../assets/manual/0026-windows-file-access-auditing.txt"),
    ),
    // 0026 - Outbound connection denials
    #[cfg(target_os = "windows")]
    (
        "BLOCKED CONNECTIONS",
        include_str!("../../assets/manual/0026-outbound-connection-denials.txt"),
    ),
    // 0026 - Checking Windows audit results
    #[cfg(target_os = "windows")]
    (
        "AUDIT RESULTS",
        include_str!("../../assets/manual/0026-checking-windows-audit-results.txt"),
    ),
    // 0019 - Resource and compatibility boundary
    (
        "LIMITS",
        include_str!("../../assets/manual/0019-resource-and-compatibility-boundary.txt"),
    ),
    // 0019 - Exit status
    (
        "EXIT STATUS",
        include_str!("../../assets/manual/0019-exit-status.txt"),
    ),
];
