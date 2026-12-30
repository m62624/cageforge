// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.smoke;

import ai.cageforge.Cageforge;
import ai.cageforge.WindowsBackendMode;
import ai.cageforge.SystemPaths;
import ai.cageforge.Temp;
import ai.cageforge.Access;
import ai.cageforge.CageforgeConfigurationException;
import ai.cageforge.CageforgeException;
import ai.cageforge.CageforgeInitializationException;
import ai.cageforge.CageforgeInvalidPageSizeException;
import ai.cageforge.CageforgeLaunchException;
import ai.cageforge.CageforgePermissionException;
import ai.cageforge.CageforgeProcess;
import ai.cageforge.CageforgeStreamException;
import ai.cageforge.CageforgeProcessException;
import ai.cageforge.CageforgeWindowsSetupException;
import ai.cageforge.CageforgeOwnerDirectoryException;
import ai.cageforge.OwnerDirectoryPolicy;
import ai.cageforge.PermissionApprover;
import ai.cageforge.PermissionScope;
import ai.cageforge.PermissionStore;
import ai.cageforge.RuntimeContext;
import ai.cageforge.SandboxProcess;
import ai.cageforge.StdioMode;
import ai.cageforge.WindowsSetup;
import ai.cageforge.WindowsSetupState;
import ai.cageforge.WindowsSetupStatus;
import ai.cageforge.WindowsSetupTarget;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Minimal Java consumer used by CI to exercise the locally assembled JAR. */
public final class Main {
    private static final String SMOKE_OUTPUT = "cageforge-java-local-consumer";
    private static final String WINDOWS_SYSTEM_ROOT = "SystemRoot";
    private static final String WINDOWS_SYSTEM32 = "System32";
    private static final String WINDOWS_CMD = "cmd.exe";
    private static final int WAIT_TIMEOUT_SECONDS = 15;

    private Main() {}

    private static void verifyMissingWindowsSetupReport() {
        var status = WindowsSetup.status();
        boolean acl = status.getSelectedBackend() == WindowsBackendMode.ACL;
        var proxy = WindowsSetup.status(WindowsBackendMode.AUTO, true);
        if (!status.getInstalledBackends().isEmpty() || status.getStaleReason() != null || status.getHint() != null
                || status.getSelectedBackend() == WindowsBackendMode.AUTO
                || status.getRequiresSetup() != acl
                || status.getInstallTarget() != (acl ? WindowsSetupTarget.ACL : null)
                || !proxy.getRequiresSetup()
                || proxy.getInstallTarget() != (acl ? WindowsSetupTarget.ACL : WindowsSetupTarget.MXC)) {
            throw new AssertionError("incorrect setup plan on a clean host");
        }
        if (acl) {
            try {
                WindowsSetup.status(WindowsBackendMode.MXC);
                throw new AssertionError("explicit MXC request fell back to ACL");
            } catch (CageforgeWindowsSetupException expected) {
                if (!expected.getMessage().contains("windows_mxc_unavailable")) throw expected;
            }
        }
        try {
            WindowsSetup.maintenance();
            throw new AssertionError("maintenance accepted missing Windows setup");
        } catch (CageforgeWindowsSetupException expected) {
            assertMissingSetupHint(expected);
        }
        try {
            WindowsSetup.verify();
            throw new AssertionError("verification accepted missing Windows setup");
        } catch (CageforgeWindowsSetupException expected) {
            assertMissingSetupHint(expected);
        }
        try (Cageforge ignored = Cageforge.fromToml(
                "default_profile = \"smoke\"\n[profiles.smoke.platforms.windows]\nbackend = \"acl\"\n")) {
            throw new AssertionError("initialization accepted missing Windows setup");
        } catch (CageforgeInitializationException expected) {
            assertMissingSetupHint(expected);
        }
        if (WindowsSetup.status().getState() != WindowsSetupState.MISSING) {
            throw new AssertionError("a setup check changed the missing installation");
        }
        System.out.println("windows-missing-setup-report=ok");
    }

    private static void assertMissingSetupHint(CageforgeException error) {
        String hint = "Stop active sandboxes and call WindowsSetup.install().";
        String report = "{\"schema_version\":1,\"category\":\"setup\","
                + "\"code\":\"windows_setup_missing\",\"severity\":\"error\","
                + "\"message\":\"The required Windows setup is missing.\","
                + "\"stage\":\"prepare\",\"platform\":\"windows\","
                + "\"operation\":\"verify_setup\",\"decision_source\":\"unknown\","
                + "\"hint\":\"" + hint + "\"}";
        if (!report.equals(error.getDiagnosticJson())
                || !error.getMessage().contains("[windows_setup_missing]")
                || !error.getMessage().contains(hint)) {
            throw new AssertionError("missing Windows setup guidance", error);
        }
    }

    private static void verifyMissingCommandReport(String toml, RuntimeContext context, Path program) {
        try (Cageforge runtime = openRuntime(toml, context, program.toString())) {
            try (SandboxProcess ignored = runtime.launch(List.of(program.toString()))) {
                throw new AssertionError("missing command was accepted as a launch");
            } catch (CageforgeLaunchException expected) {
                String report = expected.getDiagnosticJson();
                var diagnostic = RuntimeContract.checkedReport(expected, "linux_setup_handshake_failed");
                if (!"setup".equals(diagnostic.getCategory())
                        || report == null || !report.contains("\"code\":\"linux_setup_handshake_failed\"")
                        || !report.contains("\"category\":\"setup\"")
                        || !report.contains("\"stage\":\"spawn\"")
                        || !report.contains("\"platform\":\"linux\"")
                        || !report.contains("\"native\":[{\"domain\":\"errno\",\"code\":2}]")
                        || !report.contains("\"code\":\"linux_helper_command_start_failed\"")) {
                    throw new AssertionError("missing command report differs from the Rust report");
                }
                System.out.println("linux-missing-command-report=ok");
            }
        }
    }

    private static void verifyProgramReadReport(String toml, RuntimeContext context, Path program) {
        try (Cageforge runtime = openRuntime(toml, context, program.toString())) {
            try (SandboxProcess ignored = runtime.launch(List.of(program.toString()))) {
                throw new AssertionError("an executable outside the readable directory started");
            } catch (CageforgeLaunchException expected) {
                var diagnostic = RuntimeContract.checkedReport(expected, "macos_program_requires_read");
                String report = expected.getDiagnosticJson();
                if (!"policy_denied".equals(diagnostic.getCategory())
                        || !"prepare".equals(diagnostic.getStage())
                        || !"command.program".equals(diagnostic.getField())
                        || !"validate_executable".equals(diagnostic.getOperation())
                        || report == null || !report.contains("\"platform\":\"macos\"")
                        || !report.contains("\"workload_state\":\"not_created\"")) {
                    throw new AssertionError("program read denial differs from the Rust report", expected);
                }
                System.out.println("macos-program-requires-read-report=ok");
            }
        }
    }

    static ProcessBuilder consumer(String mainClass, String... args) {
        Path executable = Path.of(System.getProperty("java.home"), "bin",
                WindowsSetup.isSupported() ? "java.exe" : "java");
        var command = new java.util.ArrayList<String>();
        command.add(executable.toString());
        String cache = System.getProperty("cageforge.native.cache");
        if (cache != null) command.add("-Dcageforge.native.cache=" + cache);
        command.addAll(List.of("-cp", System.getProperty("java.class.path"), mainClass));
        command.addAll(List.of(args));
        return new ProcessBuilder(command);
    }

    static void runConsumer(String mainClass, String... args) throws Exception {
        var child = consumer(mainClass, args).inheritIO().start();
        if (!child.waitFor(600, TimeUnit.SECONDS)) {
            child.destroyForcibly();
            throw new AssertionError(mainClass + " timed out");
        }
        if (child.exitValue() != 0) throw new AssertionError(mainClass + " failed");
    }

    public static void main(String[] args) throws Exception {
        Path currentDirectory = Files.createTempDirectory("cageforge-java-smoke-")
                .toAbsolutePath().normalize();
        RuntimeContext context = new RuntimeContext(currentDirectory);
        boolean windows = WindowsSetup.isSupported();
        Path ordinary = Files.createTempFile(currentDirectory, "owner-check-", ".txt");
        try {
            OwnerDirectoryPolicy.EXCLUSIVE_ACCESS.verify(ordinary);
            throw new AssertionError("directory verification accepted a regular file");
        } catch (CageforgeOwnerDirectoryException expected) {
            String report = expected.getDiagnosticJson();
            if (report == null || !report.equals("{\"schema_version\":1,"
                    + "\"category\":\"permission\",\"code\":\"owner_directory_not_directory\","
                    + "\"severity\":\"error\",\"message\":\"The requested object is not a directory.\","
                    + "\"stage\":\"authorize\",\"operation\":\"verify_owner_directory\"}")) {
                throw new AssertionError("owner-directory input report differs from the Rust report");
            }
            System.out.println("owner-directory-report=ok");
        } finally {
            Files.delete(ordinary);
        }
        if (!windows) {
            OwnerDirectoryPolicy.EXCLUSIVE_ACCESS.verify(currentDirectory);
        }
        Path command = windows
                ? windowsSystemPath(WINDOWS_CMD)
                : Path.of("/bin/echo");
        String toml = """
                default_profile = "smoke"

                [profiles.base.command]
                program = "inherited-placeholder"

                [profiles.base.command.stdio]
                stdin = "pipe"
                stdout = "pipe"
                stderr = "pipe"

                [profiles.smoke]
                inherits = ["base"]
                description = "Native smoke"

                [profiles.smoke.filesystem]
                mode = "restricted"
                paths = [{ path = ".", access = "read-write" }]

                [profiles.smoke.platforms.windows]
                backend = "acl"

                [profiles.smoke.network]
                mode = "disabled"

                [profiles.smoke.platforms.windows.local_ipc]
                windows_named_pipe_mode = "os_policy"
                """;

        List<String> profileNames = Cageforge.profileNames(toml);
        if (!List.of("base", "smoke").equals(profileNames)) {
            throw new CageforgeException("unexpected profile names: " + profileNames);
        }
        try {
            Cageforge.profileNames("default_profile = [");
            throw new CageforgeException("invalid TOML was accepted");
        } catch (CageforgeConfigurationException expected) {
            String report = expected.getDiagnosticJson();
            if (report == null || !report.contains("\"schema_version\":1")
                    || !report.contains("\"category\":\"configuration\"")
                    || !report.contains("\"code\":\"invalid_toml\"")
                    || !"invalid_toml".equals(expected.getCode())) {
                throw new CageforgeException("configuration diagnostic missing or invalid");
            }
            System.out.println("typed-errors=ok");
        }
        try {
            Cageforge.profileNames("[profiles.demo.filesystem]\npahts = { \"private-path\" = true }");
            throw new AssertionError("unknown TOML field was accepted");
        } catch (CageforgeConfigurationException expected) {
            String report = expected.getDiagnosticJson();
            if (report == null || !report.contains("\"suggestion\":\"paths\"")
                    || report.contains("pahts") || report.contains("private-path")) {
                throw new CageforgeException("configuration suggestion missing or not redacted");
            }
        }
        try (PermissionStore store = PermissionStore.open(currentDirectory.resolve("permission-store.json"))) {
            try {
                store.listPage(0);
                throw new AssertionError("invalid permission page size was accepted");
            } catch (CageforgeInvalidPageSizeException expected) {
                String report = expected.getDiagnosticJson();
                if (report == null || !report.contains("\"code\":\"permission_store_invalid_page_size\"")
                        || !report.contains("\"category\":\"permission\"")) {
                    throw new CageforgeException("permission store diagnostic missing or invalid");
                }
            }
        }
        for (String name : List.of("read-only", "development", "direct", "proxy", "build")) {
            String source = Cageforge.templateToml(name);
            if (Cageforge.profileDescription(source) == null) {
                throw new AssertionError("missing template description " + name);
            }
            Cageforge.checkToml(source, null, context);
        }
        if (!"Native smoke".equals(Cageforge.profileDescription(toml))
                || Cageforge.profileDescription(toml, "base") != null) {
            throw new AssertionError("profile selection ignored default_profile");
        }
        for (SystemPaths set : SystemPaths.values()) {
            String source = Cageforge.builder().system(set).windowsBackend(WindowsBackendMode.ACL)
                    .windowsOsPipes().temp(Temp.PRIVATE).path(Path.of("."), Access.READ_WRITE)
                    .path(Path.of("private"), Access.DENY)
                    .paths(List.of(Path.of("a"), Path.of("b")), Access.READ).toToml();
            if (!source.contains("temp = \"private\"") || !source.contains("read-write")
                    || !source.contains("deny")) {
                throw new AssertionError("incomplete configuration");
            }
            Cageforge.checkToml(source, null, context);
        }
        String source = Cageforge.builder().system(List.of(currentDirectory.resolve("tools #1"),
                currentDirectory.resolve("tools [2]"))).toToml();
        if (!source.contains("tools #1") || !source.contains("tools [2]")) {
            throw new AssertionError("custom runtime export");
        }
        Cageforge.checkToml(source, null, context);
        try {
            Cageforge.builder().system(List.of(Path.of("relative"))).toToml();
            throw new AssertionError("relative system path was accepted");
        } catch (CageforgeConfigurationException expected) {
            if (expected.getDiagnosticJson() == null || !expected.getDiagnosticJson().contains("filesystem.system")) {
                throw new AssertionError("missing system path diagnostic");
            }
        }
        Cageforge.checkToml(toml, "smoke", context);
        try {
            Cageforge.permissionRequest(toml, "smoke", context, "", null, null, null);
            throw new AssertionError("empty permission identity was accepted");
        } catch (CageforgeConfigurationException expected) {
            String report = expected.getDiagnosticJson();
            if (report == null || !report.contains("\"code\":\"permission_invalid_identity\"")
                    || !report.contains("\"category\":\"permission\"")) {
                throw new CageforgeException("preflight diagnostic missing or invalid");
            }
        }
        String preflightToml = toml + "\n[profiles.smoke.approval]\nmode = \"preflight\"\n";
        try (Cageforge owner = Cageforge.fromToml(preflightToml, "smoke", context);
             SandboxProcess unexpected = owner.launch()) {
            throw new AssertionError("missing preflight grant was accepted");
        } catch (CageforgePermissionException expected) {
            String report = expected.getDiagnosticJson();
            if (report == null || !report.contains("\"code\":\"preflight_grant_required\"")
                    || !report.contains("\"category\":\"permission\"")
                    || !report.contains("\"stage\":\"authorize\"")
                    || !report.contains("\"decision_source\":\"unknown\"")
                    || !report.contains("\"workload_state\":\"not_created\"")) {
                throw new AssertionError("missing-grant report differs from the Rust report");
            }
            System.out.println("missing-preflight-grant-report=ok");
        }
        SessionAccess.verifyPreflight(context, command);
        System.out.println("toml-validation=ok");
        System.out.println("native-target=" + Cageforge.nativeTarget());
        String support = Cageforge.traceSupportJson();
        if (!support.contains("\"lifecycle\":\"available\"")
                || !support.contains("\"native_operations\":\"conditional\"")
                || !support.contains("\"file_open_limitation\"")) {
            throw new AssertionError("missing trace coverage");
        }
        boolean cleanupWindowsSetup = false;
        Path approvedInput = null;
        Path processFixture = currentDirectory.resolve("binding-process.exe");
        var helpers = HelperContract.open(context);
        try {
            if (windows) {
                WindowsSetupStatus initial = WindowsSetup.status(WindowsBackendMode.ACL);
                WindowsSetupState initialSetup = initial.getState();
                if ("1".equals(System.getenv("CAGEFORGE_EXPECT_MISSING_WINDOWS_SETUP"))
                        && initialSetup != WindowsSetupState.MISSING) {
                    throw new AssertionError("the fresh CI runner must start without Cageforge setup");
                }
                if (initialSetup == WindowsSetupState.MISSING) {
                    verifyMissingWindowsSetupReport();
                    try {
                        WindowsSetup.verify(helpers);
                        throw new AssertionError("explicit helpers created the missing setup");
                    } catch (CageforgeWindowsSetupException expected) {
                        String retry = "WindowsSetup.install(WindowsSetupTarget.AUTO, helpers)";
                        if (!expected.getMessage().contains(retry) || !expected.getDiagnosticJson().contains(retry)) {
                            throw new AssertionError("setup guidance changed the helper pair", expected);
                        }
                    }
                }
                if (initialSetup == WindowsSetupState.STALE) {
                    throw new AssertionError(initial.getHint());
                }
                cleanupWindowsSetup = initialSetup == WindowsSetupState.MISSING;
                if (initial.getInstallTarget() != null) {
                    WindowsSetup.install(initial.getInstallTarget(), helpers);
                }
                var ready = WindowsSetup.status(WindowsBackendMode.ACL, true, helpers);
                if (ready.getState() != WindowsSetupState.READY || ready.getHint() != null
                        || !ready.getInstalledBackends().contains(WindowsBackendMode.ACL)
                        || ready.getSelectedBackend() != WindowsBackendMode.ACL
                        || !ready.getRequiresSetup() || ready.getInstallTarget() != null) {
                    throw new CageforgeException("ACL setup did not become ready");
                }
                if (WindowsSetup.status().getSelectedBackend() == WindowsBackendMode.MXC) {
                    ReviewContract.checkMxcCeiling(context);
                    var proxy = WindowsSetup.status(WindowsBackendMode.MXC, true);
                    boolean installed = ready.getInstalledBackends().contains(WindowsBackendMode.MXC);
                    if (proxy.getInstallTarget() != (installed ? null : WindowsSetupTarget.MXC)) {
                        throw new AssertionError("incorrect MXC Proxy setup plan");
                    }
                }
                WindowsSetup.verify(helpers);
                if (cleanupWindowsSetup) RuntimeContract.checkMaintenance(helpers);
            }
            String nativeTarget = Cageforge.nativeTarget();
            if (nativeTarget.startsWith("linux-")) {
                verifyMissingCommandReport(toml, context, currentDirectory.resolve("missing-command"));
            } else if (nativeTarget.startsWith("macos-")) {
                verifyProgramReadReport(toml, context, RuntimeContract.binary(args).toRealPath());
            }
            verifyExplicitPaths(context, currentDirectory, windows);
            System.out.println("stage=concurrent-instances");
            List<String> argv = windows
                    ? List.of(command.toString(), "/d", "/c", "echo", SMOKE_OUTPUT)
                    : List.of(command.toString(), SMOKE_OUTPUT);
            if (windows) {
                String strictToml = toml.replace("windows_named_pipe_mode = \"os_policy\"", "");
                try (Cageforge runtime = openRuntime(strictToml, context, argv.get(0));
                     SandboxProcess unexpected = runtime.launch(argv)) {
                    throw new AssertionError("strict Windows pipe policy started a command");
                } catch (CageforgeLaunchException failure) {
                    if (!"windows_unsupported_capability".equals(failure.getCode())
                            || !"unsupported".equals(failure.getCategory())
                            || failure.getHint() == null || !failure.getHint().contains("os_policy")) {
                        throw new AssertionError("unexpected Windows pipe diagnostic", failure);
                    }
                }
            }
            if (windows && "1".equals(System.getenv("CAGEFORGE_TEST_EXPECT_NO_PSEC"))) {
                String networkToml = toml.replace("mode = \"disabled\"",
                        "mode = \"enabled\"\nunix_socket_mode = \"enabled\"");
                try (Cageforge runtime = openRuntime(networkToml, context, argv.get(0));
                     SandboxProcess unexpected = runtime.launch(argv)) {
                    throw new AssertionError("network launch on a host without PSEC");
                } catch (CageforgeLaunchException failure) {
                    if (!"windows_psec_unavailable".equals(failure.getCode())
                            || !"unsupported".equals(failure.getCategory())
                            || failure.getHint() == null || !failure.getHint().contains("network.mode")
                            || failure.getDiagnosticJson() == null
                            || !failure.getDiagnosticJson().contains("windows_psec_unavailable")) {
                        throw new AssertionError("unexpected Windows networking diagnostic", failure);
                    }
                }
            }
            try (Cageforge warmupRuntime = openRuntime(toml, context, argv.get(0))) {
                runCommand(warmupRuntime, argv);
            }
            try (Cageforge firstRuntime = openRuntime(toml, context, argv.get(0));
                 Cageforge secondRuntime = openRuntime(toml, context, argv.get(0))) {
                var first = java.util.concurrent.CompletableFuture.runAsync(
                        () -> runCommand(firstRuntime, argv));
                var second = java.util.concurrent.CompletableFuture.runAsync(
                        () -> runCommand(secondRuntime, argv));
                java.util.concurrent.CompletableFuture.allOf(first, second).join();
                firstRuntime.close();
                firstRuntime.close();
                secondRuntime.close();
                secondRuntime.close();
                System.out.println("concurrent-instances=ok");
            }
            try (Cageforge runtime = openRuntime(toml, context, argv.get(0));
                 var first = runtime.start();
                 var second = runtime.start()) {
                first.shutdown();
                first.shutdown();
                try (var ignored = first.launch(argv)) {
                    throw new AssertionError("closed session accepted a command");
                } catch (CageforgeLaunchException expected) {
                    // The other session still owns its own commands.
                }
                if (windows) {
                    try {
                        WindowsSetup.pruneAll(true);
                        throw new AssertionError("idle session permitted cleanup");
                    } catch (CageforgeWindowsSetupException expected) {
                        // No changes are permitted with an active session.
                    }
                }
                var single = runtime.oneShot();
                for (int i = 0; i < 3; i++) {
                    try (var child = i == 1 ? single.launch(argv) : second.launch(argv)) {
                        if (!Integer.valueOf(0).equals(child.waitForAsync().join().getExitCode())) {
                            throw new AssertionError("independent launch failed");
                        }
                    }
                }
                try (var ignored = single.launch(argv)) {
                    throw new AssertionError("one-shot accepted a second launch");
                } catch (CageforgeLaunchException expected) {
                    // Each OneShot can start one process tree.
                }
            }
            if (windows) {
                var stats = WindowsSetup.stats(helpers);
                try {
                    WindowsSetup.prune("not-registered", true, helpers);
                    throw new AssertionError("unknown project accepted");
                } catch (CageforgeWindowsSetupException failure) {
                    var report = failure.getDiagnostic();
                    if (report == null || !"windows_setup_project_cleanup".equals(report.getCode())
                            || report.getCauses().size() != 1
                            || !"windows_project_unknown".equals(report.getCauses().get(0).getCode())
                            || report.getHint() == null || !report.getHint().contains("WindowsSetup.stats(helpers)")
                            || failure.getDiagnosticJson() == null || failure.getDiagnosticJson().contains("cageforge-cli")) {
                        throw new AssertionError("missing project diagnostic", failure);
                    }
                }
                var preview = WindowsSetup.pruneAll(true, helpers);
                var archived = WindowsSetup.pruneRecovery(false, true);
                if (stats.getProjects().isEmpty() || preview.getRestored() != stats.getObjects()
                        || WindowsSetup.prune(stats.getProjects().get(0).getId(), true, helpers).getRestored() < 0
                        || archived.getRestored() != 0
                        || !stats.equals(WindowsSetup.stats())) {
                    throw new AssertionError("inconsistent Windows cleanup preview");
                }
            }
            try (Cageforge runtime = Cageforge.fromToml(withProgram(toml, argv.get(0)), null, context, null, helpers);
                 SandboxProcess process = runtime.launch(argv)) {
                if (!process.getWarnings().isEmpty()) {
                    throw new AssertionError("unexpected launch warnings for the offline profile");
                }
                String stdout = new String(
                        process.getStdout().readAllBytes(), StandardCharsets.UTF_8);
                if (!stdout.contains(SMOKE_OUTPUT)) {
                    throw new CageforgeException("unexpected sandbox stdout: " + stdout);
                }
                if (!Integer.valueOf(0).equals(process.waitForAsync().join().getExitCode())) {
                    throw new CageforgeException("sandbox command did not exit successfully");
                }
                System.out.println("consumer-smoke=ok");
            }
            try (Cageforge runtime = openRuntime(toml, context, argv.get(0));
                 SandboxProcess unexpected = runtime.launch(argv, currentDirectory)) {
                throw new AssertionError("accepted a directory as a diagnostic log");
            } catch (CageforgeStreamException failure) {
                String report = failure.getDiagnosticJson();
                if (report == null || !report.contains("diagnostic_log_open_failed")) {
                    throw new AssertionError("missing diagnostic log error", failure);
                }
            }
            int expectedStatus = windows ? 513 : 7;
            List<String> nonzeroArgv = windows
                    ? List.of(command.toString(), "/d", "/c", "exit", Integer.toString(expectedStatus))
                    : List.of("/bin/sh", "-c", "exit 7");
            try (Cageforge runtime = openRuntime(toml, context, nonzeroArgv.get(0));
                 SandboxProcess process = runtime.launch(nonzeroArgv, currentDirectory.resolve("run.jsonl"))) {
                if (!Integer.valueOf(expectedStatus).equals(process.waitForAsync().join().getExitCode())) {
                    throw new AssertionError("ordinary nonzero exit status was not preserved");
                }
                String journal = Files.readString(currentDirectory.resolve("run.jsonl"));
                if (!journal.contains("\"operation\":\"workload_exit\"")
                        || !journal.contains("\"exit_code\":" + expectedStatus)) {
                    throw new AssertionError("missing workload exit in diagnostic log");
                }
                System.out.println("nonzero-exit-result=ok");
            }
            ExampleChecks.run(args);
            SessionAccess.main(new String[]{"acl"});
            if (windows && WindowsSetup.status().getSelectedBackend() == WindowsBackendMode.MXC) {
                SessionAccess.main(new String[]{"mxc"});
            }
            System.out.println("stage=dynamic-escalation");
            approvedInput = Files.createTempDirectory("cageforge-java-approved-")
                    .toAbsolutePath().normalize();
            String onDemandToml = withProgram(toml, argv.get(0)) + """

                    [profiles.smoke.approval]
                    mode = "on-demand"
                    timeout_ms = 10000
                    on_timeout = "deny"
                    persistence = "session"
                    """;
            PermissionApprover host = new PermissionApprover();
            try (Cageforge runtime = Cageforge.fromToml(onDemandToml, null, context);
                 var session = runtime.start();
                 var one = session.command(argv).stdin(StdioMode.NULL).request().path(approvedInput, Access.READ)
                         .reason("read an approved input").build();
                 var other = runtime.oneShot().command(List.of(argv.get(0), "different"))
                         .request().path(approvedInput, Access.READ).build();
                 var scope = session.request().path(approvedInput, Access.READ).reason(null).build()) {
                if (!one.getArgv().equals(argv) || scope.getReason() != null || one.getReason() == null) {
                    throw new AssertionError("approval review differs from the requested command");
                }
                try (var mismatch = host.approve(one, PermissionScope.LAUNCH);
                     var ignored = other.spawn(mismatch)) {
                    throw new AssertionError("a different command accepted the expansion");
                } catch (CageforgePermissionException expected) {
                    if (!expected.getMessage().contains("[approval_foreign_grant]")) throw expected;
                }
                try (var launch = host.approve(one, PermissionScope.LAUNCH);
                     SandboxProcess process = one.spawn(launch)) {
                    if (!Integer.valueOf(0).equals(process.waitFor().getExitCode())) {
                        throw new AssertionError("approved process failed");
                    }
                    try (var ignored = one.spawn(launch)) {
                        throw new AssertionError("grant reused");
                    } catch (CageforgePermissionException expected) {
                        if (!expected.getMessage().contains("approval_grant_used")) throw expected;
                    }
                }
                try (var launch = host.approve(one, PermissionScope.LAUNCH)) {
                    if (!Integer.valueOf(0).equals(one.run(launch).getExitCode())) {
                        throw new AssertionError("approved output failed");
                    }
                }
                try (var grant = host.approve(scope, PermissionScope.SESSION)) {
                    session.apply(grant);
                }
                if (!session.waitIdle(30000) || !session.isIdle()) throw new AssertionError("session is busy");
                session.close(30000);
                System.out.println("dynamic-escalation=ok");
            }
            if (windows) {
                Files.copy(Path.of(args[0]), processFixture);
            }
            List<String> longRunningArgv = windows
                    ? List.of(processFixture.toString(), "sleep", "30")
                    : List.of(Path.of("/bin/sh").toString(), "-c", "sleep 30");
            System.out.println("stage=java-process-facade");
            try (Cageforge runtime = openRuntime(toml, context, argv.get(0))) {
                CageforgeProcess javaProcess = runtime.launchProcess(argv);
                String javaStdout = new String(
                        javaProcess.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                if (!javaStdout.contains(SMOKE_OUTPUT)) {
                    throw new CageforgeException("unexpected Java Process stdout: " + javaStdout);
                }
                if (!javaProcess.waitFor(WAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
                    throw new CageforgeProcessException("Java Process did not finish in time");
                }
                if (javaProcess.exitValue() != 0 || javaProcess.isAlive()
                        || javaProcess.pid() <= 0) {
                    throw new CageforgeProcessException("invalid Java Process completion state");
                }
                if (javaProcess.onExit().get(WAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                        != javaProcess) {
                    throw new CageforgeProcessException("onExit returned a different Process");
                }
            }
            try (Cageforge runtime = openRuntime(toml, context, longRunningArgv.get(0))) {
                CageforgeProcess javaProcess = runtime.launchProcess(longRunningArgv);
                if (javaProcess.waitFor(1, TimeUnit.MILLISECONDS)) {
                    throw new CageforgeProcessException(
                            "timed Java Process wait unexpectedly completed");
                }
                if (!javaProcess.isAlive()) {
                    throw new CageforgeProcessException("timed Java Process wait killed the child");
                }
                javaProcess.destroyForcibly();
                if (!javaProcess.waitFor(WAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                        || javaProcess.isAlive()) {
                    throw new CageforgeProcessException(
                            "destroyForcibly did not terminate the child");
                }
            }
            System.out.println("java-process-facade=ok");
            System.out.println("stage=closed-handles");
            Cageforge closedRuntime = openRuntime(toml, context, argv.get(0));
            closedRuntime.close();
            closedRuntime.close();
            boolean runtimeRejected = false;
            try {
                closedRuntime.launch(argv);
            } catch (CageforgeException expected) {
                // A closed runtime must reject new native operations.
                runtimeRejected = true;
            }
            if (!runtimeRejected) {
                throw new CageforgeException("closed runtime accepted a launch");
            }
            Cageforge processOwner = openRuntime(toml, context, argv.get(0));
            SandboxProcess closedProcess = processOwner.launch(argv);
            closedProcess.close();
            closedProcess.close();
            processOwner.close();
            boolean processRejected = false;
            try {
                closedProcess.tryWait();
            } catch (CageforgeException expected) {
                // A closed process must reject new native operations and retain
                // the existing exception class with the shared report.
                if (expected.getClass() != CageforgeException.class
                        || expected.getDiagnosticJson() == null
                        || !expected.getDiagnosticJson().contains("\"code\":\"process_handle_closed\"")) {
                    throw new AssertionError("closed process diagnostic is missing or incorrect");
                }
                processRejected = true;
            }
            if (!processRejected) {
                throw new CageforgeException("closed process accepted a status query");
            }
            System.out.println("closed-handles=ok");
            System.out.println("stage=wait-kill");
            try (Cageforge runtime = openRuntime(toml, context, longRunningArgv.get(0));
                 SandboxProcess process = runtime.launch(longRunningArgv)) {
                var wait = process.waitForAsync();
                boolean running = false;
                for (int attempt = 0; attempt < 40; attempt++) {
                    if (process.tryWait() == null) {
                        running = true;
                        break;
                    }
                    Thread.sleep(50);
                }
                if (!running) {
                    throw new CageforgeException("long-running sandbox command exited too early");
                }
                process.kill();
                wait.get(WAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
                System.out.println("wait-kill=ok");
            }
            System.out.println("stage=stream-kill");
            try (Cageforge runtime = openRuntime(toml, context, longRunningArgv.get(0));
                 SandboxProcess process = runtime.launch(longRunningArgv)) {
                var blockedRead = java.util.concurrent.CompletableFuture.supplyAsync(
                        () -> {
                            try {
                                return process.getStdout().read();
                            } catch (java.io.IOException error) {
                                throw new java.util.concurrent.CompletionException(error);
                            }
                        });
                Thread.sleep(100);
                process.kill();
                blockedRead.get(WAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
                System.out.println("stream-kill=ok");
            }
            System.out.println("stage=write-kill");
            try (Cageforge runtime = openRuntime(toml, context, longRunningArgv.get(0));
                 SandboxProcess process = runtime.launch(longRunningArgv)) {
                var blockedWrite = java.util.concurrent.CompletableFuture.runAsync(
                        () -> {
                            try {
                                process.getStdin().write(new byte[16 * 1024 * 1024]);
                            } catch (java.io.IOException | CageforgeException expected) {
                                // Killing the boundary closes the pipe peer.
                            }
                        });
                Thread.sleep(100);
                if (blockedWrite.isDone()) {
                    throw new CageforgeException("stdin write did not block as expected");
                }
                process.kill();
                blockedWrite.get(WAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
                System.out.println("write-kill=ok");
            }
            System.out.println("stage=close-kill");
            try (Cageforge runtime = openRuntime(toml, context, longRunningArgv.get(0));
                 SandboxProcess process = runtime.launch(longRunningArgv)) {
                var wait = process.waitForAsync();
                Thread.sleep(100);
                process.close();
                wait.get(WAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS);
                System.out.println("close-kill=ok");
            }
            System.out.println("stage=async-cancel");
            try (Cageforge runtime = openRuntime(toml, context, longRunningArgv.get(0));
                 SandboxProcess process = runtime.launch(longRunningArgv)) {
                var wait = process.waitForAsync();
                Thread.sleep(100);
                if (!wait.cancel(true)) {
                    throw new CageforgeException("wait future could not be cancelled");
                }
                if (process.tryWait() == null) {
                    throw new CageforgeException("future cancellation did not terminate process");
                }
                System.out.println("async-cancel=ok");
            }
            System.out.println("stage=stdin-eof");
            String eofToml = toml + """

                    [profiles.smoke.command.stdio]
                    stdin = "pipe"
                    stdout = "null"
                    stderr = "null"
                    """;
            List<String> eofArgv = windows
                    ? List.of(processFixture.toString(), "stdin-eof")
                    : List.of(Path.of("/bin/sh").toString(), "-c", "cat >/dev/null");
            try (Cageforge runtime = openRuntime(eofToml, context, eofArgv.get(0));
                 SandboxProcess process = runtime.launch(eofArgv)) {
                process.getStdin().write("eof".getBytes(StandardCharsets.UTF_8));
                process.getStdin().close();
                Integer eofStatus = process.waitForAsync().get(WAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                        .getExitCode();
                if (!Integer.valueOf(0).equals(eofStatus)) {
                    throw new CageforgeException("stdin EOF command exited with " + eofStatus);
                }
                System.out.println("stdin-eof=ok");
            }
            System.out.println("stage=null-stdin");
            String nullInputToml = toml + """

                    [profiles.smoke.command.stdio]
                    stdin = "null"
                    """;
            List<String> probe = windows
                    ? List.of(processFixture.toString(), "stdin-probe")
                    : List.of("/bin/sh", "-c", "if read -r line; then exit 8; fi; echo eof; echo probe-error >&2");
            try (Cageforge runtime = openRuntime(nullInputToml, context, probe.get(0));
                 SandboxProcess process = runtime.launch(probe)) {
                if (process.getStdin() != null || process.getStdout() == null || process.getStderr() == null) {
                    throw new CageforgeException("an explicit null stdin must keep inherited output pipes");
                }
                Integer status = process.waitForAsync().get(WAIT_TIMEOUT_SECONDS, TimeUnit.SECONDS).getExitCode();
                String output = new String(process.getStdout().readAllBytes(), StandardCharsets.UTF_8);
                String error = new String(process.getStderr().readAllBytes(), StandardCharsets.UTF_8);
                if (!Integer.valueOf(0).equals(status) || !output.strip().equals("eof") || !error.contains("probe-error")) {
                    throw new CageforgeException("unexpected child streams with null stdin");
                }
                System.out.println("null-stdin=ok");
            }
            System.out.println("stage=stdio-routing");
            String nonPipedToml = toml + """

                    [profiles.smoke.command.stdio]
                    stdin = "null"
                    stdout = "null"
                    stderr = "null"
                    """;
            try (Cageforge runtime = openRuntime(nonPipedToml, context, argv.get(0));
                 SandboxProcess process = runtime.launch(argv)) {
                if (process.getStdin() != null || process.getStdout() != null
                        || process.getStderr() != null) {
                    throw new CageforgeException("TOML stdio routing was not preserved");
                }
                if (!Integer.valueOf(0).equals(process.waitForAsync().join().getExitCode())) {
                    throw new CageforgeException("non-piped sandbox command failed");
                }
                System.out.println("stdio-routing=ok");
            }
        } finally {
            try {
                if (windows && cleanupWindowsSetup) {
                    var report = WindowsSetup.uninstall(helpers);
                    if (WindowsSetup.status().getState() != WindowsSetupState.MISSING) {
                        throw new CageforgeException("Windows setup was not removed");
                    }
                    var pending = WindowsSetup.pruneRecovery(true, true);
                    var retry = WindowsSetup.pruneRecovery();
                    if (report.getRestored() < 0 || report.getUnresolved() < 0
                            || pending.getRestored() != 0 || pending.getUnresolved() != report.getUnresolved()
                            || retry.getRestored() + retry.getUnresolved() != report.getUnresolved()) {
                        throw new AssertionError("Windows cleanup lost or repeated permission records");
                    }
                }
            } finally {
                HelperContract.close(helpers);
                // Keep managed paths available during Windows cleanup.
                Files.deleteIfExists(currentDirectory.resolve("run.jsonl"));
                Files.deleteIfExists(processFixture);
                if (approvedInput != null) {
                    Files.deleteIfExists(approvedInput);
                }
            }
        }
    }

    private static void verifyExplicitPaths(RuntimeContext context, Path base, boolean windows) throws Exception {
        Path input = Files.writeString(base.resolve("input.txt"), "verified\n");
        List<String> read = windows
                ? List.of(windowsSystemPath("findstr.exe").toString(), "verified", input.toString())
                : List.of("/bin/cat", input.toString());
        try {
            for (boolean allow : List.of(false, true)) {
                var builder = Cageforge.builder().temp(Temp.PRIVATE);
                if (windows) builder.windowsBackend(WindowsBackendMode.ACL).windowsOsPipes();
                if (allow) builder.path(Path.of("."), Access.READ);
                try (var runtime = builder.build(context);
                     var session = runtime.start();
                     var child = session.launchProcess(read)) {
                    int code = child.waitFor();
                    String output = new String(child.getInputStream().readAllBytes()).trim();
                    if ((code == 0) != allow || !output.equals(allow ? "verified" : "")) {
                        throw new AssertionError("the argument or working directory changed access");
                    }
                }
            }
        } finally {
            Files.deleteIfExists(input);
        }
        System.out.println("explicit-paths=ok");
    }

    private static String withProgram(String toml, String program) {
        return toml.replace(
                "program = \"inherited-placeholder\"",
                "program = \"" + tomlString(Path.of(program)) + "\"");
    }

    private static Cageforge openRuntime(String toml, RuntimeContext context, String program) {
        return Cageforge.fromToml(withProgram(toml, program), null, context);
    }

    private static void runCommand(Cageforge runtime, List<String> argv) {
        try (SandboxProcess process = runtime.launch(argv)) {
            if (!Integer.valueOf(0).equals(process.waitForAsync().join().getExitCode())) {
                throw new CageforgeException("concurrent sandbox command failed");
            }
        }
    }

    private static String tomlString(Path path) {
        return path.toString().replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static Path windowsSystemPath(String... components) {
        Path path = Path.of(System.getenv(WINDOWS_SYSTEM_ROOT), WINDOWS_SYSTEM32);
        for (String component : components) {
            path = path.resolve(component);
        }
        return path;
    }
}
