// SPDX-License-Identifier: Apache-2.0

package ai.cageforge;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class JavaApiTest {
    @Test
    void linuxGuiIsTypedAndAnUnsupportedRequestFailsBeforeLoadingTheBackend() {
        var builder = Cageforge.builder().linuxGui(LinuxGuiMode.X11);
        Function<Cageforge, LinuxGuiMode> sandbox = Cageforge::getLinuxGui;
        Function<Session, LinuxGuiMode> session = Session::getLinuxGui;
        assertNotNull(sandbox);
        assertNotNull(session);
        if (!Cageforge.nativeTarget().startsWith("linux-")) {
            assertThrows(UnsupportedPlatformException.class, builder::build);
        }
    }

    @Test
    void explicitWindowsPairIsOptionalAndCheckedBeforeJniLoads() {
        if (WindowsSetup.isSupported()) return;
        assertThrows(UnsupportedPlatformException.class, () -> WindowsSetup.install(WindowsSetupTarget.ACL, null));
        assertThrows(UnsupportedPlatformException.class, () -> WindowsSetup.status(WindowsBackendMode.ACL, false, null));
        assertThrows(UnsupportedPlatformException.class, () -> WindowsSetup.verify(null));
        assertThrows(UnsupportedPlatformException.class, () -> WindowsSetup.stats(null));
        assertThrows(UnsupportedPlatformException.class, () -> WindowsSetup.maintenance(null));
        assertThrows(UnsupportedPlatformException.class, () -> WindowsSetup.prune("project", true, null));
        assertThrows(UnsupportedPlatformException.class, () -> WindowsSetup.pruneAll(true, null));
        assertThrows(UnsupportedPlatformException.class, () -> WindowsSetup.uninstall(null));
    }

    @Test
    void missingPackagedResourceHasReportBeforeJniLoads(@TempDir Path directory) {
        String key = "cageforge.native.cache";
        String previous = System.getProperty(key);
        String platform = Cageforge.nativeTarget().split("-")[0];
        String library = switch (platform) {
            case "linux" -> "libcageforge_java.so";
            case "macos" -> "libcageforge_java.dylib";
            default -> "cageforge_java.dll";
        };
        try {
            System.setProperty(key, directory.resolve("private-fixture-value").toString());
            // The Gradle test runtime is deliberately unbundled. No JNI
            // library or sandbox workload is loaded by this test.
            CageforgeException error = assertThrows(CageforgeException.class,
                    () -> Cageforge.profileNames("default_profile = \"smoke\"\n[profiles.smoke]\n"));
            String report = error.getDiagnosticJson();
            assertNotNull(report);
            assertTrue(report.contains("\"code\":\"native_resource_unavailable\""));
            assertTrue(report.contains("\"platform\":\"" + platform + "\""));
            assertTrue(report.contains("\"value\":\"" + library + "\""));
            assertFalse(report.contains("private-fixture-value"));
            assertFalse(error.getMessage().contains("private-fixture-value"));
        } finally {
            if (previous == null) {
                System.clearProperty(key);
            } else {
                System.setProperty(key, previous);
            }
        }
    }

    @Test
    void ownerDirectoryRequiresAnAbsoluteLocalPath() {
        assertThrows(CageforgeOwnerDirectoryException.class,
                () -> OwnerDirectoryPolicy.EXCLUSIVE_ACCESS.verify(Path.of("relative")));
    }

    @Test
    void permissionStoreRequiresAnAbsolutePath() {
        assertThrows(
                CageforgeStorePathException.class,
                () -> PermissionStore.open(Path.of("permissions.json")));
    }

    @Test
    void javaCanConstructTheKotlinRuntimeContext() {
        Path runtimeDirectory = Path.of(System.getProperty("java.io.tmpdir"), "cageforge-java");
        Path minimalDirectory = runtimeDirectory.resolve("minimal");
        RuntimeContext context = new RuntimeContext(runtimeDirectory, minimalDirectory);
        assertEquals(runtimeDirectory, context.getCurrentDirectory());
        assertEquals(minimalDirectory, context.getMinimalPath());
    }

    @Test
    void sessionBudgetSupportsSeparateLimitsAndAnExplicitReset() {
        var unlimited = new NetworkLimits();
        var traffic = new NetworkLimits(Long.MAX_VALUE, null);
        var connections = new NetworkLimits(null, Integer.MAX_VALUE);
        var change = new PermissionChange.NetworkLimits(traffic, unlimited);
        assertEquals(Long.MAX_VALUE, change.getBefore().getBytes());
        assertEquals(unlimited, change.getAfter());
        assertEquals(Integer.MAX_VALUE, connections.getConnections());
        assertThrows(CageforgeConfigurationException.class, () -> new NetworkLimits(0L, null));
        assertThrows(CageforgeConfigurationException.class, () -> new NetworkLimits(null, -1));
    }

    @Test
    void javaCanConfigureCommandsAndReviewTypedChanges() {
        Function<Session, Command> command = Session::command;
        BiFunction<OneShot, List<String>, Command> standalone = OneShot::command;
        Function<Command, Output> capture = Command::output;
        Function<Command, ProcessResult> wait = Command::status;
        Function<Command, SandboxProcess> launch = Command::spawn;
        Function<Command, RequestBuilder<LaunchRequest>> review = c -> c.currentDir(Path.of("app"))
                .env("VALUE", "").envRemove("LOG").stdin(StdioMode.NULL)
                .stdout(StdioMode.PIPE).stderr(StdioMode.PIPE)
                .timeout(Duration.ofSeconds(1)).request().net("example.org:443", DomainAccess.DENY);
        Function<SessionRequest, List<PermissionChange>> changes = SessionRequest::getChanges;
        Function<SessionRequest, PermissionSet> removed = SessionRequest::getRevoked;
        Function<LaunchRequest, PolicyReview> current = LaunchRequest::getCurrent;
        Function<LaunchRequest, PolicyReview> proposed = LaunchRequest::getProposed;
        Function<LaunchRequest, List<PermissionScope>> scopes = LaunchRequest::getScopes;
        Function<PolicyCeiling, Cageforge> external =
                limits -> Cageforge.fromTomlFile(Path.of("config.toml"), "agent", new RuntimeContext(), limits);
        for (Object item : List.of(command, standalone, capture, wait, launch, review, changes, removed,
                current, proposed, scopes, external)) assertNotNull(item);
        assertThrows(CageforgeConfigurationException.class, () ->
                Cageforge.builder().approval(PermissionMode.ON_DEMAND, Duration.ofNanos(1)));
        assertThrows(NoSuchMethodException.class, () -> RequestBuilder.class.getMethod("net", String.class));
        assertThrows(NoSuchMethodException.class, () -> Command.class.getMethod("build"));
    }

    @Test
    void reusableCommandsAndInspectionAreAvailableFromJava() {
        var command = CommandRequest.of("tool", "", "a b")
                .environmentBase(EnvironmentBase.CORE)
                .env("LOG", "secret-value").envRemove("HOME")
                .envFilter("TOKEN*", EnvironmentFilterAction.EXCLUDE)
                .timeout(Duration.ofSeconds(2));
        assertEquals(List.of("tool", "", "a b"), command.getArgv());
        assertEquals(StdioMode.NULL, command.getStdin());
        assertEquals(StdioMode.PIPE, command.getStdout());
        assertEquals(StdioMode.PIPE, command.getStderr());
        assertEquals(Duration.ofSeconds(2), command.getTimeout());
        assertThrows(UnsupportedOperationException.class, command.getArgv()::clear);
        // The packaged consumer checks native environment normalization and list immutability.
        Function<CommandRequest, List<EnvironmentFilter>> filters = CommandRequest::getFilters;
        Function<CommandRequest, List<EnvironmentOverride>> overrides = CommandRequest::getOverrides;
        assertNotNull(filters);
        assertNotNull(overrides);
        assertFalse(command.toString().contains("secret-value"));
        BiFunction<Session, CommandRequest, Command> session = Session::command;
        BiFunction<Cageforge, CommandRequest, Command> commandFromRequest = Cageforge::command;
        BiFunction<OneShot, CommandRequest, Command> once = OneShot::command;
        Function<PolicyCeiling, List<CeilingLayer>> layers = PolicyCeiling::getLayers;
        Function<CeilingLayer, List<CeilingPath>> paths = CeilingLayer::getPaths;
        Function<Session, GatewayConfig> gateway = Session::getGateway;
        Consumer<Path> checkFile = Cageforge::checkTomlFile;
        for (Object item : List.of(session, commandFromRequest, once, layers, paths, gateway, checkFile)) {
            assertNotNull(item);
        }
    }

    @Test
    void javaSeesTheCompleteKotlinFacade() {
        Supplier<List<String>> templateNames = Cageforge::templateNames;
        Function<String, List<String>> profileNames = Cageforge::profileNames;
        TriFunction<String, String, RuntimeContext, Cageforge> fromToml = Cageforge::fromToml;
        TriConsumer<String, String, RuntimeContext> checkToml = Cageforge::checkToml;
        TriFunction<String, String, RuntimeContext, PermissionRequest> permissionRequest =
                Cageforge::permissionRequest;
        Function<Path, Cageforge> fromTomlFile = Cageforge::fromTomlFile;
        Supplier<String> nativeTarget = Cageforge::nativeTarget;
        Function<Cageforge, SandboxProcess> launch = Cageforge::launch;
        BiFunction<Cageforge, List<String>, SandboxProcess> launchArgv = Cageforge::launch;
        Function<Cageforge, Process> launchProcess = Cageforge::launchProcess;
        Function<SandboxProcess, Process> asJavaProcess = SandboxProcess::asJavaProcess;
        Consumer<Cageforge> closeRuntime = Cageforge::close;
        Function<Session, SessionRequest> requestAccess =
                session -> session.request().path("reports", Access.READ).build();
        BiFunction<PermissionRequest, PermissionScope, PermissionGrant> approve = new PermissionApprover()::approve;
        BiFunction<SessionRequest, PermissionScope, SessionGrant> approveSession = new PermissionApprover()::approve;
        BiFunction<LaunchRequest, PermissionScope, LaunchGrant> approveLaunch = new PermissionApprover()::approve;
        BiFunction<LaunchRequest, LaunchGrant, SandboxProcess> spawn = LaunchRequest::spawn;
        BiFunction<LaunchRequest, LaunchGrant, Output> run = LaunchRequest::run;
        Function<LaunchRequest, Boolean> canRemember = LaunchRequest::canRemember;
        Function<LaunchGrant, PermissionScope> launchScope = LaunchGrant::getScope;
        Function<PermissionRequest, GrantId> grantId = PermissionRequest::getGrantId;
        Function<PermissionRequest, List<LocalIpcEndpoint>> localIpc = PermissionRequest::getLocalIpc;
        Function<Path, PermissionStore> openStore = PermissionStore::open;
        BiFunction<PermissionStore, PermissionRequest, PermissionGrant> getGrant =
                PermissionStore::get;
        TriConsumer<PermissionStore, PermissionGrant, PermissionRequest> putGrant =
                PermissionStore::put;
        TriFunction<PermissionStore, Integer, GrantPageCursor, GrantPage> listPage =
                PermissionStore::listPage;
        BiFunction<PermissionStore, GrantId, RevokeResult> revoke = PermissionStore::revoke;
        Consumer<PermissionStore> revokeAll = PermissionStore::revokeAll;
        Consumer<PermissionStore> closeStore = PermissionStore::close;
        Function<SandboxProcess, Integer> processId = SandboxProcess::getId;
        Function<SandboxProcess, InputStream> stdout = SandboxProcess::getStdout;
        Function<SandboxProcess, InputStream> stderr = SandboxProcess::getStderr;
        Function<SandboxProcess, OutputStream> stdin = SandboxProcess::getStdin;
        Function<SandboxProcess, ProcessResult> waitFor = SandboxProcess::waitFor;
        Function<SandboxProcess, ProcessResult> tryWait = process -> process.tryWait();
        Function<SandboxProcess, CompletableFuture<ProcessResult>> waitForAsync =
                SandboxProcess::waitForAsync;
        Consumer<SandboxProcess> kill = SandboxProcess::kill;
        Consumer<SandboxProcess> closeProcess = SandboxProcess::close;
        Supplier<Boolean> windows = WindowsSetup::isSupported;
        Runnable install = WindowsSetup::install;
        Supplier<WindowsSetupStatus> status = WindowsSetup::status;
        Runnable verify = WindowsSetup::verify;
        Supplier<WindowsMaintenanceStatus> maintenance = WindowsSetup::maintenance;
        Function<WindowsMaintenanceSettings, WindowsMaintenanceStatus> save = WindowsSetup::updateMaintenance;
        Supplier<WindowsUninstallReport> uninstall = WindowsSetup::uninstall;

        assertNotNull(templateNames);
        assertNotNull(profileNames);
        assertNotNull(fromToml);
        assertNotNull(checkToml);
        assertNotNull(permissionRequest);
        assertNotNull(fromTomlFile);
        assertNotNull(nativeTarget);
        assertNotNull(launch);
        assertNotNull(launchArgv);
        assertNotNull(launchProcess);
        assertNotNull(asJavaProcess);
        assertNotNull(closeRuntime);
        assertNotNull(requestAccess);
        assertNotNull(approve);
        assertNotNull(approveSession);
        assertNotNull(approveLaunch);
        assertNotNull(spawn);
        assertNotNull(run);
        assertNotNull(canRemember);
        assertNotNull(launchScope);
        Function<LaunchRequest, GrantId> launchId = LaunchRequest::getGrantId;
        Function<PermissionGrant, PermissionScope> profileScope = PermissionGrant::getScope;
        Function<GrantSummary, PermissionScope> storedScope = GrantSummary::getScope;
        Function<HelperManager, HelperStatus> helpers = HelperManager::status;
        for (Object item : List.of(launchId, profileScope, storedScope, helpers)) assertNotNull(item);
        assertNotNull(grantId);
        assertNotNull(localIpc);
        assertNotNull(openStore);
        assertNotNull(getGrant);
        assertNotNull(putGrant);
        assertNotNull(listPage);
        assertNotNull(revoke);
        assertNotNull(revokeAll);
        assertNotNull(closeStore);
        assertNotNull(processId);
        assertNotNull(stdout);
        assertNotNull(stderr);
        assertNotNull(stdin);
        assertNotNull(waitFor);
        assertNotNull(tryWait);
        assertNotNull(waitForAsync);
        assertNotNull(kill);
        assertNotNull(closeProcess);
        assertNotNull(windows);
        assertNotNull(install);
        assertNotNull(status);
        assertNotNull(verify);
        assertNotNull(maintenance);
        assertNotNull(save);
        if (!windows.get()) assertThrows(UnsupportedPlatformException.class, maintenance::get);
        assertNotNull(uninstall);
    }

    @FunctionalInterface
    private interface TriFunction<A, B, C, R> {
        R apply(A first, B second, C third);
    }

    @FunctionalInterface
    private interface TriConsumer<A, B, C> {
        void accept(A first, B second, C third);
    }
}
