// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.smoke;

import ai.cageforge.Access;
import ai.cageforge.Cageforge;
import ai.cageforge.CageforgeConfigurationException;
import ai.cageforge.CageforgeException;
import ai.cageforge.CageforgeLaunchException;
import ai.cageforge.CageforgeProcessException;
import ai.cageforge.CageforgeWindowsSetupException;
import ai.cageforge.Diagnostic;
import ai.cageforge.Output;
import ai.cageforge.PermissionApprover;
import ai.cageforge.PermissionScope;
import ai.cageforge.RuntimeContext;
import ai.cageforge.SandboxProcess;
import ai.cageforge.Session;
import ai.cageforge.StdioMode;
import ai.cageforge.WindowsSetup;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;

/** The two consumers use exactly the same program, policy and byte markers. */
final class RuntimeContract {
    private static final String VARIABLE = "CAGEFORGE_FIXTURE_VAR";
    private static final String VERIFIED = "verified\r\n";

    private RuntimeContract() {}

    public static void main(String[] args) throws Exception {
        checkGateway();
    }

    private static void checkGateway() throws Exception {
        Path root = Files.createTempDirectory("gateway ").toRealPath();
        Path file = root.resolve("gateway.toml");
        try (var input = RuntimeContract.class.getResourceAsStream("/network-gateway.toml")) {
            String text = new String(input.readAllBytes(), StandardCharsets.UTF_8)
                    + "\n[profiles.gateway-base.approval]\nmode = \"preflight\"\n";
            Files.writeString(file, text);
            var context = new RuntimeContext(root);
            for (String name : new String[] {"gateway-base", "restricted-network", null}) {
                String field = "\"dns_timeout_ms\":" + ("gateway-base".equals(name) ? "1200" : "750");
                try (var memory = Cageforge.fromToml(text, name, context);
                     var disk = Cageforge.fromTomlFile(file, name)) {
                    for (var source : List.of(memory, disk)) {
                        String explanation = source.explain();
                        if (!explanation.contains(field + ",") && !explanation.contains(field + "}")) {
                            throw new AssertionError("Expected " + field + " in " + explanation);
                        }
                    }
                }
            }
            String invalid = text.replace("dns_timeout_ms = 750", "dns_timeout_ms = 0");
            Files.writeString(file, invalid);
            for (boolean disk : List.of(false, true)) {
                try (var unexpected = disk ? Cageforge.fromTomlFile(file) : Cageforge.fromToml(invalid, null, context)) {
                    throw new AssertionError("Zero DNS timeout accepted");
                } catch (CageforgeConfigurationException failure) {
                    var report = failure.getDiagnostic();
                    if (!"configuration".equals(failure.getCategory()) || !"invalid_value".equals(failure.getCode())
                            || report == null || !report.getCode().equals(failure.getCode())
                            || !report.getCategory().equals(failure.getCategory())
                            || !"restricted-network".equals(failure.getProfile())
                            || !"network.gateway.dns_timeout_ms".equals(failure.getField())
                            || !"config_resolve".equals(report.getStage())) throw failure;
                }
            }
            System.out.println("java-gateway-timeout=ok");
        } finally {
            Files.deleteIfExists(file);
            Files.delete(root);
        }
    }

    // Only called for the installation created by this consumer.
    static void checkMaintenance() {
        var current = WindowsSetup.maintenance();
        var original = current.getSettings();
        if (!current.getPath().isAbsolute() || !Files.isRegularFile(current.getPath())
                || !"maintenance.toml".equals(current.getPath().getFileName().toString())
                || current.getUsesDefaults() || current.getIssue() != null || current.getDeferredRecords() < 0
                || !original.getEnabled() || original.getCheckIntervalHours() != 24 || original.getUnusedDays() != 30
                || original.getMaxDatabaseMib() != 512 || original.getTargetDatabaseMib() != 384
                || original.getIdleSeconds() != 60) {
            throw new AssertionError("unexpected ACL maintenance defaults");
        }
        try {
            WindowsSetup.updateMaintenance(original.withTargetDatabaseMib(512));
            throw new AssertionError("invalid cleanup thresholds accepted");
        } catch (CageforgeWindowsSetupException failure) {
            checkedReport(failure, "windows_setup_maintenance_invalid");
        }
        for (long invalid : List.of(-1L, 4_294_967_296L)) {
            try {
                WindowsSetup.updateMaintenance(original.withIdleSeconds(invalid));
                throw new AssertionError("integer conversion lost precision");
            } catch (CageforgeWindowsSetupException expected) {
                if (!expected.getMessage().contains("idleSeconds")) throw expected;
            }
        }
        var updated = WindowsSetup.updateMaintenance(original.withEnabled(false).withCheckIntervalHours(12)
                .withUnusedDays(14).withMaxDatabaseMib(1024).withTargetDatabaseMib(768).withIdleSeconds(90));
        try {
            WindowsSetup.updateMaintenance(original.withUnusedDays(2));
            throw new AssertionError("a stale edit replaced newer settings");
        } catch (CageforgeWindowsSetupException failure) {
            checkedReport(failure, "windows_setup_maintenance_conflict");
        }
        for (var status : List.of(updated, WindowsSetup.maintenance())) {
            var saved = status.getSettings();
            if (!status.getPath().equals(current.getPath()) || status.getIssue() != null || saved.getEnabled()
                    || saved.getCheckIntervalHours() != 12 || saved.getUnusedDays() != 14
                    || saved.getMaxDatabaseMib() != 1024 || saved.getTargetDatabaseMib() != 768
                    || saved.getIdleSeconds() != 90 || original.getUnusedDays() != 30) {
                throw new AssertionError("Windows settings did not round trip");
            }
        }
        WindowsSetup.updateMaintenance(updated.getSettings().withEnabled(true).withCheckIntervalHours(24)
                .withUnusedDays(30).withMaxDatabaseMib(512).withTargetDatabaseMib(384).withIdleSeconds(60));
    }

    static Path binary(String[] args) throws Exception {
        String name = WindowsSetup.isSupported() ? "binding-process.exe" : "binding-process";
        return args.length != 0 ? Path.of(args[0])
                : Path.of(RuntimeContract.class.getProtectionDomain().getCodeSource().getLocation().toURI())
                        .getParent().getParent().resolve("bin").resolve(name);
    }

    static void run(Path source, String backend) throws Exception {
        checkGateway();
        String name = source.getFileName().toString();
        Path root = Files.createTempDirectory("jvm commands ").toRealPath();
        Path app = root.resolve("app");
        Path reports = root.resolve("reports");
        Path tool = app.resolve(name);
        Path profile = root.resolve("fixture.toml");
        try {
            Files.createDirectory(app);
            Files.createDirectory(reports);
            Files.copy(source, tool);
            if (!WindowsSetup.isSupported() && !tool.toFile().setExecutable(true, true)) {
                throw new AssertionError("Cannot prepare the binding fixture");
            }
            Files.writeString(app.resolve("job.log"), "application");
            Files.writeString(reports.resolve("job.log"), VERIFIED);
            String mapping = Cageforge.nativeTarget().startsWith("macos-")
                    ? "[profiles.fixture.platforms.macos.runtime]\nexecutable_roots = [" + quote(app) + "]\n" : "";
            Files.writeString(profile, """
                    default_profile = "fixture"
                    [profiles.fixture.filesystem]
                    paths = [{ path = "app", access = "read" }]
                    [profiles.fixture.command]
                    program = %s
                    args = ["read", "job.log"]
                    working_directory = "app"
                    environment.set = { CAGEFORGE_FIXTURE_VAR = "profile" }
                    [profiles.fixture.approval]
                    mode = "on-demand"
                    [profiles.fixture.platforms.windows]
                    backend = "%s"
                    [profiles.fixture.platforms.windows.local_ipc]
                    windows_named_pipe_mode = "os_policy"
                    %s
                    """.formatted(quote(tool), backend, mapping));
            try (var resource = RuntimeContract.class.getResourceAsStream("/permission-ceiling-shared.toml");
                 var review = Cageforge.permissionRequest(
                         new String(resource.readAllBytes(), StandardCharsets.UTF_8), "review", new RuntimeContext(root))) {
                var operations = review.getFilesystem().stream()
                        .filter(rule -> rule.getSecond().equals(app.toString()))
                        .map(rule -> rule.getFirst()).toList();
                if (!operations.equals(List.of("read"))) throw new AssertionError("Effective review " + operations);
            }
            try (var runtime = Cageforge.fromTomlFile(profile); var session = runtime.start()) {
                checkOptions(session, tool.toString(), "mxc".equals(backend));
                checkSession(session, tool.toString(), reports);
                closeRetry(session, tool.toString());
            }
            System.out.println("java-runtime-contract=ok");
            Main.runConsumer("ai.cageforge.smoke.CommandContractKt",
                    profile.toString(), tool.toString(), reports.toString(), backend);
        } finally {
            Files.deleteIfExists(tool);
            Files.deleteIfExists(app.resolve("job.log"));
            Files.deleteIfExists(reports.resolve("job.log"));
            Files.deleteIfExists(app);
            Files.deleteIfExists(reports);
            Files.deleteIfExists(profile);
            Files.deleteIfExists(root);
        }
    }

    private static String quote(Path path) {
        return "\"" + path.toString().replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    static Diagnostic checkedReport(CageforgeException failure, String code) {
        var report = failure.getDiagnostic();
        if (report == null || !code.equals(report.getCode()) || !code.equals(failure.getCode())
                || !report.getCategory().equals(failure.getCategory())) {
            throw new AssertionError("Expected " + code + ", exception returned "
                    + failure.getCode() + " / " + failure.getCategory() + ", report " + failure.getDiagnosticJson(), failure);
        }
        return report;
    }

    private static void checkOptions(Session session, String tool, boolean mxc) {
        List<String> args = List.of(tool, "argv", "", "two words", "a\"b", "c\\d", "строка");
        expect(session.command(args).output(), 0, String.join("\0", args.subList(2, args.size())) + "\0");
        var env = List.of(tool, "env", VARIABLE);
        expect(session.command(env).env(VARIABLE, "override").output(), 0, "override");
        expect(session.command(env).env(VARIABLE, "").output(), 0, "");
        expect(session.command(env).envRemove(VARIABLE).output(), 7, "");
        expect(session.command(env).output(), 0, "profile");
        var status = session.command(env).envRemove(VARIABLE).stdout(StdioMode.NULL);
        if (mxc) {
            try {
                status.status();
                throw new AssertionError("MXC accepted mixed inherited and null streams");
            } catch (CageforgeLaunchException failure) {
                var report = checkedReport(failure, "windows_mxc_policy");
                if (!"unsupported".equals(report.getCategory())
                        || !"prepare".equals(report.getStage())) throw failure;
            }
            status.stdin(StdioMode.NULL).stderr(StdioMode.NULL);
        }
        if (status.status().getExitCode() != 7) {
            throw new AssertionError("Lost status without capture");
        }
        for (int n : List.of(1_048_576, 1_048_577)) {
            var result = session.command(List.of(tool, "streams", Integer.toString(n))).output();
            boolean truncated = n > 1_048_576;
            if (result.getExitCode() != 0 || result.getStdoutTruncated() != truncated
                    || result.getStderrTruncated() != truncated) {
                throw new AssertionError("Incorrect stream truncation");
            }
            byte[] expected = new byte[1_048_576];
            Arrays.fill(expected, (byte) 0xff);
            if (!Arrays.equals(result.getStdout(), expected)) throw new AssertionError("Corrupt stdout");
            Arrays.fill(expected, (byte) 0xfe);
            if (!Arrays.equals(result.getStderr(), expected)) throw new AssertionError("Corrupt stderr");
        }
        try {
            session.command(List.of(tool, "sleep", "30")).timeout(Duration.ofMillis(300)).output();
            throw new AssertionError("Missing timeout");
        } catch (CageforgeLaunchException failure) {
            var report = checkedReport(failure, Cageforge.nativeTarget().split("-")[0] + "_process_timed_out");
            if (!"timeout".equals(report.getCategory()) || !"wait".equals(report.getStage())) throw failure;
        }
        if (!session.isIdle()) {
            throw new AssertionError("Timed-out command still registered in the session");
        }
        try (var child = session.command(List.of(tool, "sleep", "30")).timeout(Duration.ofMillis(300)).spawn()) {
            try {
                child.waitFor(Duration.ofSeconds(5));
                throw new AssertionError("Missing deadline on a retained process");
            } catch (CageforgeProcessException failure) {
                checkedReport(failure, Cageforge.nativeTarget().split("-")[0] + "_process_timed_out");
            }
            if (!session.isIdle()) throw new AssertionError("Retained process prevents idle");
            try {
                child.tryWait();
                throw new AssertionError("Lost timeout on a second poll");
            } catch (CageforgeProcessException failure) {
                checkedReport(failure, Cageforge.nativeTarget().split("-")[0] + "_process_timed_out");
            }
        }
    }

    private static void checkSession(Session session, String tool, Path reports) throws Exception {
        String path = reports.resolve("job.log").toString();
        var read = List.of(tool, "read", path);
        expect(session.command().output(), 0, "application");
        expect(session.command(read).output(), 7, "");
        for (Access access : List.of(Access.READ, Access.DENY)) {
            boolean grant = access == Access.READ;
            // The service starts a fresh descendant only after the policy changes.
            try (var old = session.command(List.of(tool, "read-after-stdin", path))
                    .stdin(StdioMode.PIPE).stdout(StdioMode.PIPE).stderr(StdioMode.PIPE)
                    .timeout(Duration.ofSeconds(60)).spawn()) {
                if (old.getStdout().read() != 'R' || session.isIdle()) throw new AssertionError("Service not ready");
                try (var request = session.request().path(reports, access).build();
                     var decision = new PermissionApprover().approve(request, PermissionScope.SESSION)) {
                    session.apply(decision);
                }
                expect(session.command(read).output(), grant ? 0 : 7, grant ? VERIFIED : "");
                finishService(old, grant ? 7 : 0, grant ? "" : VERIFIED);
            }
            if (grant) expect(session.command().currentDir(reports).output(), 0, VERIFIED);
            expect(session.command().output(), 0, "application");
        }
        if (!session.waitIdle(Duration.ofSeconds(10))) throw new AssertionError("Process left after changes");
    }

    private static void finishService(SandboxProcess process, int exit, String text) throws Exception {
        process.getStdin().write(1);
        process.getStdin().close();
        byte[] out = process.getStdout().readAllBytes();
        if (process.getStderr().readAllBytes().length != 0 || process.waitFor().getExitCode() != exit
                || !Arrays.equals(out, text.getBytes(StandardCharsets.UTF_8))) {
            throw new AssertionError("The old service or descendant changed access");
        }
    }

    private static void closeRetry(Session session, String tool) {
        var saved = session.command();
        var delay = Duration.ofMillis(1);
        try (var child = session.command(List.of(tool, "sleep", "30")).spawn()) {
            if (session.waitIdle(delay)) throw new AssertionError("The child exited early");
            try {
                session.close(delay);
                throw new AssertionError("Closed an active session");
            } catch (CageforgeLaunchException expected) {
                checkedReport(expected, "session_close_timeout");
            }
            if (child.waitFor(delay) != null) throw new AssertionError("Timed close killed the child");
            try (var ignored = saved.spawn()) {
                throw new AssertionError("Admission reopened");
            } catch (CageforgeLaunchException expected) {
                checkedReport(expected, "session_closed");
            }
            child.kill();
            if (child.waitFor(Duration.ofSeconds(30)) == null) throw new AssertionError("Child not reaped");
        }
        session.close(Duration.ofSeconds(30));
        session.close(Duration.ofSeconds(30));
    }

    private static void expect(Output result, int code, String text) {
        if (result.getExitCode() != code || !Arrays.equals(result.getStdout(), text.getBytes(StandardCharsets.UTF_8))
                || result.getStderr().length != 0 || result.getStdoutTruncated() || result.getStderrTruncated()) {
            throw new AssertionError("Unexpected status or bytes for fixture command");
        }
    }
}
