// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.smoke;

import ai.cageforge.Access;
import ai.cageforge.Cageforge;
import ai.cageforge.NativeHelpers;
import ai.cageforge.CageforgeConfigurationException;
import ai.cageforge.CageforgeException;
import ai.cageforge.CageforgeLaunchException;
import ai.cageforge.CageforgePermissionException;
import ai.cageforge.CageforgeProcessException;
import ai.cageforge.CageforgeWindowsSetupException;
import ai.cageforge.CommandRequest;
import ai.cageforge.Diagnostic;
import ai.cageforge.DomainAccess;
import ai.cageforge.EnvironmentBase;
import ai.cageforge.EnvironmentFilterAction;
import ai.cageforge.GatewayConfig;
import ai.cageforge.LinuxGuiMode;
import ai.cageforge.NetworkLimits;
import ai.cageforge.NetworkRoute;
import ai.cageforge.NetworkUsage;
import ai.cageforge.Output;
import ai.cageforge.PermissionApprover;
import ai.cageforge.PermissionChange;
import ai.cageforge.PermissionMode;
import ai.cageforge.PermissionScope;
import ai.cageforge.PolicyCeiling;
import ai.cageforge.RuntimeContext;
import ai.cageforge.SandboxProcess;
import ai.cageforge.Session;
import ai.cageforge.StdioMode;
import ai.cageforge.Temp;
import ai.cageforge.WindowsBackendMode;
import ai.cageforge.WindowsSetup;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;

/** The two consumers use exactly the same program, policy and byte markers. */
final class RuntimeContract {
    private static final String VARIABLE = "CAGEFORGE_FIXTURE_VAR";
    private static final String VERIFIED = "verified\r\n";

    static final GatewayConfig SESSION_GATEWAY = new GatewayConfig(
            Duration.ofMillis(1500), Duration.ofMillis(750), Duration.ofMillis(2500),
            Duration.ofSeconds(4), Duration.ofSeconds(30), 32, 16, 8, 16_384, null);

    private RuntimeContract() {}

    private static void checkSessionGateway(Session session) {
        if (session.getLinuxGui() != LinuxGuiMode.DISABLED) throw new AssertionError("Unexpected display");
        var actual = session.getGateway();
        if (!SESSION_GATEWAY.equals(actual)) throw new AssertionError("Session limits changed: " + actual);
    }

    public static void main(String[] args) throws Exception {
        checkGateway();
    }

    private static void checkFinalEnvironment(RuntimeContext context) {
        String profile = """
                default_profile = "app"
                [profiles.app.approval]
                mode = "preflight"
                [profiles.app.command]
                program = "tool"
                environment.set = { BLOCK = "private" }
                """;
        var independent = CommandRequest.of("other");
        String limit = "[ceilings.owner.environment]\nremove = [\"BLOCK\"]";
        try (var owner = PolicyCeiling.fromToml(limit, "owner", context);
             var sandbox = Cageforge.fromToml(profile, null, context, owner);
             var cleaned = sandbox.command().envRemove("BLOCK").request().build();
             var separate = sandbox.command(independent).request().build()) {
            if (!cleaned.getArgv().equals(List.of("tool")) || !separate.getArgv().equals(List.of("other"))) {
                throw new AssertionError("Wrong command after applying owner restrictions");
            }
            for (var denied : List.of(sandbox.command(), sandbox.command(List.of("other")),
                    sandbox.command(List.of("other")).envRemove("BLOCK").env("BLOCK", "new"),
                    sandbox.command(independent.env("BLOCK", "new")))) {
                try (var unexpected = denied.request().build()) {
                    throw new AssertionError("Owner accepted a forbidden environment assignment");
                } catch (CageforgeConfigurationException failure) {
                    checkedReport(failure, "composition_environment_override_denied");
                }
            }
        }
    }

    private static void checkPrivateStreams(Path tool, WindowsBackendMode mode) throws Exception {
        var builder = Cageforge.builder().windowsBackend(mode).windowsOsPipes()
                .temp(Temp.PRIVATE).path(tool.getParent(), Access.READ);
        if (mode == WindowsBackendMode.MXC) builder.windowsOsSockets();
        Path data;
        try (var sandbox = builder.build(new RuntimeContext(tool.getParent()));
             var session = sandbox.start()) {
            var captured = session.command(List.of(tool.toString(), "env", "TMPDIR")).output();
            if (captured.getExitCode() != 0 || captured.getStdout().length == 0) {
                throw new AssertionError("Missing private Temp path");
            }
            data = Path.of(new String(captured.getStdout(), StandardCharsets.UTF_8));
            try (var child = session.command(List.of(tool.toString(), "private-temp"))
                    .stdin(StdioMode.INHERIT).stdout(StdioMode.INHERIT).stderr(StdioMode.INHERIT)
                    .timeout(Duration.ofSeconds(30)).spawn()) {
                if (child.getStdin() != null || child.getStdout() != null || child.getStderr() != null) {
                    throw new AssertionError("Inherited streams exposed a pipe");
                }
                if (child.waitFor().getExitCode() != 37) throw new AssertionError("Missing child exit code");
            }
            if (!Files.readString(data.resolve("marker")).equals("inherited")) {
                throw new AssertionError("Commands did not share private Temp");
            }
        }
        if (Files.exists(data)) throw new AssertionError("Leaked private Temp");
    }

    static void checkMxcChildProxy(RuntimeContext context, Path cmd) throws Exception {
        var requests = new AtomicInteger();
        var origin = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        origin.createContext("/probe", exchange -> {
            try (exchange) {
                requests.incrementAndGet();
                exchange.sendResponseHeaders(204, -1);
            }
        });
        origin.start();
        int port = origin.getAddress().getPort();
        try (var sandbox = Cageforge.builder().windowsBackend(WindowsBackendMode.MXC)
                .windowsOsPipes().windowsOsSockets().path(Path.of("."), Access.READ)
                .temp(Temp.PRIVATE).net("127.0.0.1/32:" + port, DomainAccess.ALLOW).build(context);
             var session = sandbox.start()) {
            if (session.getNetworkRoute() != NetworkRoute.PROXY) throw new AssertionError("Expected MXC proxy");
            for (String host : List.of("127.0.0.1", "localhost")) {
                var argv = List.of(cmd.toString(), "/d", "/c", "curl.exe", "-q", "-sS", "--max-time", "5",
                        "-o", "NUL", "-w", "%{http_code}", "http://" + host + ":" + port + "/probe");
                var result = session.command(argv).timeout(Duration.ofSeconds(30)).output();
                expect(result, 0, host.equals("127.0.0.1") ? "204" : "403");
            }
            if (requests.get() != 1) throw new AssertionError("Unexpected origin requests: " + requests);
        } finally {
            origin.stop(0);
        }
    }

    private static void checkNetworkLimits(PolicyCeiling owner, Cageforge sandbox, Session session) {
        if (session.getNetworkRoute() != sandbox.getNetworkRoute()) throw new AssertionError("Initial route changed");
        var initial = new NetworkLimits(100L << 20, 4);
        var requested = new NetworkLimits(500L << 20, 2);
        var maximum = new NetworkLimits(1L << 30, 4);
        var layer = owner.getLayers().get(0);
        if (!layer.getSource().getNetwork() || !maximum.equals(layer.getNetworkLimits())
                || !maximum.equals(owner.getNetworkLimits())) throw new AssertionError(layer);
        for (var limits : List.of(new NetworkLimits(), new NetworkLimits(2L << 30, 1),
                new NetworkLimits(1L, 5))) {
            try (var ignored = session.request().networkLimits(limits).build()) {
                throw new AssertionError("Exceeded owner limits " + limits);
            } catch (CageforgePermissionException failure) {
                checkedReport(failure, "approval_ceiling_exceeded");
            }
        }
        try (var ignored = session.command(List.of("tool")).request().networkLimits(requested).build()) {
            throw new AssertionError("One command changed session limits");
        } catch (CageforgePermissionException failure) {
            checkedReport(failure, "approval_scope_mismatch");
        }
        try (var request = session.request().networkLimits(requested).build();
             var smaller = request.narrow(request.getAdditional());
             var decision = new PermissionApprover().approve(request, PermissionScope.SESSION)) {
            if (!initial.equals(request.getCurrent().getNetworkLimits())
                    || !requested.equals(request.getProposed().getNetworkLimits())
                    || !request.getChanges().equals(List.of(new PermissionChange.NetworkLimits(initial, requested)))
                    || !new NetworkLimits(initial.getBytes(), 2).equals(smaller.getProposed().getNetworkLimits())
                    || !initial.equals(session.getNetworkLimits())) throw new AssertionError(request.getChanges());
            session.apply(decision);
        }
        if (session.getNetworkRoute() != NetworkRoute.OFFLINE || !requested.equals(session.getNetworkLimits()) || !initial.equals(sandbox.getNetworkLimits())
                || !new NetworkUsage(0, 0).equals(session.getNetworkUsage())) {
            throw new AssertionError("Incorrect session totals after apply");
        }
    }

    private static void checkLimitConversions(RuntimeContext context) {
        var limits = new NetworkLimits(Long.MAX_VALUE, Integer.MAX_VALUE);
        try (var sandbox = Cageforge.builder().approval(PermissionMode.PREFLIGHT).networkLimits(limits).build(context)) {
            if (!limits.equals(sandbox.getNetworkLimits())) throw new AssertionError("Limits lost in TOML");
        }
        try (var ignored = PolicyCeiling.fromToml("[ceilings.owner.network_limits]\nconnections = 2147483648",
                "owner", context)) {
            throw new AssertionError("Accepted a ceiling outside the JVM range");
        } catch (CageforgeConfigurationException expected) {
            if (!expected.getMessage().contains("JVM range")) throw expected;
        }
        try {
            Cageforge.checkToml("[profiles.app.network_limits]\nconnections = 2147483648", "app", context);
            throw new AssertionError("Accepted a profile outside the JVM range");
        } catch (CageforgeConfigurationException expected) {
            if (!expected.getMessage().contains("JVM range")) throw expected;
        }
    }

    private static void checkLinuxGui(RuntimeContext context) throws Exception {
        boolean linux = Cageforge.nativeTarget().startsWith("linux-");
        try (var input = RuntimeContract.class.getResourceAsStream("/linux-desktop.toml")) {
            String source = new String(input.readAllBytes(), StandardCharsets.UTF_8);
            try (var request = Cageforge.permissionRequest(source, null, context)) {
                var expected = linux ? LinuxGuiMode.AUTO : LinuxGuiMode.DISABLED;
                if (request.getLinuxGui() != expected) throw new AssertionError("Wrong display capability");
            }
        }
        Path file = context.getCurrentDirectory().resolve("desktop.toml");
        try (var input = RuntimeContract.class.getResourceAsStream("/linux-gui.toml")) {
            String source = new String(input.readAllBytes(), StandardCharsets.UTF_8);
            Files.writeString(file, source);
            for (String name : new String[] {null, "desktop", "console", "online"}) {
                var expected = linux && !"console".equals(name) ? LinuxGuiMode.WAYLAND : LinuxGuiMode.DISABLED;
                var route = linux && "online".equals(name) ? NetworkRoute.PROXY : NetworkRoute.OFFLINE;
                try (var disk = Cageforge.fromTomlFile(file, name);
                     var memory = Cageforge.fromToml(source, name, context);
                     var review = Cageforge.permissionRequest(source, name, context)) {
                    if (disk.getLinuxGui() != expected || memory.getLinuxGui() != expected || review.getLinuxGui() != expected) {
                        throw new AssertionError("Wrong Linux display mode for " + name);
                    }
                    if (disk.getNetworkRoute() != route || memory.getNetworkRoute() != route) {
                        throw new AssertionError("Wrong network route for " + name);
                    }
                }
            }
            if (linux) {
                try {
                    Cageforge.checkToml(source, "direct", context);
                    throw new AssertionError("Allowed direct networking on a private display");
                } catch (CageforgeConfigurationException expected) {
                    if (!"linux_gui_network_conflict".equals(expected.getCode())) throw expected;
                }
            }
        } finally {
            Files.deleteIfExists(file);
        }
        if (linux) {
            var builder = Cageforge.builder().linuxGui(LinuxGuiMode.AUTO)
                    .approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND);
            try (var sandbox = builder.build(context);
                 var review = sandbox.command(List.of("tool")).request().build()) {
                if (review.getCurrent().getLinuxGui() != LinuxGuiMode.AUTO
                        || review.getProposed().getLinuxGui() != LinuxGuiMode.AUTO) {
                    throw new AssertionError("Display missing from review");
                }
                var request = sandbox.command(List.of("tool")).request().net("example.org:443", DomainAccess.ALLOW);
                try (var change = request.build()) {
                    if (change.getCurrent().getRoute() != NetworkRoute.OFFLINE
                            || change.getProposed().getRoute() != NetworkRoute.PROXY
                            || change.getProposed().getLinuxGui() != LinuxGuiMode.AUTO
                            || sandbox.getNetworkRoute() != NetworkRoute.OFFLINE) {
                        throw new AssertionError("Wrong network or display in the proposed change");
                    }
                }
            }
        }
    }

    private static void checkGateway() throws Exception {
        Path root = Files.createTempDirectory("gateway ").toRealPath();
        Path file = root.resolve("gateway.toml");
        try (var input = RuntimeContract.class.getResourceAsStream("/network-gateway.toml")) {
            String text = new String(input.readAllBytes(), StandardCharsets.UTF_8)
                    + "\n[profiles.gateway-base.approval]\nmode = \"preflight\"\n";
            Files.writeString(file, text);
            var context = new RuntimeContext(root);
            ReviewContract.verify(context);
            checkLinuxGui(context);
            checkFinalEnvironment(context);
            checkLimitConversions(context);
            for (String name : new String[] {"gateway-base", "restricted-network", null}) {
                String field = "\"dns_timeout_ms\":" + ("gateway-base".equals(name) ? "1200" : "750");
                boolean base = "gateway-base".equals(name);
                var expected = new GatewayConfig(Duration.ofMillis(1500), Duration.ofMillis(base ? 1200 : 750),
                        Duration.ofMillis(2500), Duration.ofSeconds(4), Duration.ofSeconds(30),
                        32, 16, 8, 16_384, base ? 1_048_576L : null);
                Cageforge.checkTomlFile(file, name);
                try (var memory = Cageforge.fromToml(text, name, context);
                     var disk = Cageforge.fromTomlFile(file, name)) {
                    for (var source : List.of(memory, disk)) {
                        if (!expected.equals(source.getGateway())) throw new AssertionError(source.getGateway());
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
    static void checkMaintenance(NativeHelpers helpers) {
        var current = WindowsSetup.maintenance(helpers);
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
                .withUnusedDays(14).withMaxDatabaseMib(1024).withTargetDatabaseMib(768).withIdleSeconds(90), helpers);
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
            if (WindowsSetup.isSupported()) {
                checkPrivateStreams(tool, "mxc".equals(backend) ? WindowsBackendMode.MXC : WindowsBackendMode.ACL);
            } else if (!tool.toFile().setExecutable(true, true)) {
                throw new AssertionError("Cannot prepare the binding fixture");
            }
            Files.writeString(app.resolve("job.log"), "application");
            Files.writeString(reports.resolve("job.log"), VERIFIED);
            Files.writeString(profile, """
                    default_profile = "fixture"
                    [profiles.fixture.network_limits]
                    bytes = 104857600
                    connections = 4
                    [profiles.fixture.filesystem]
                    paths = [{ path = "app", access = "read" }]
                    [profiles.fixture.network.gateway]
                    handshake_timeout_ms = 1500
                    dns_timeout_ms = 750
                    connect_timeout_ms = 2500
                    response_header_timeout_ms = 4000
                    relay_idle_timeout_ms = 30000
                    max_concurrent_connections = 32
                    max_requests_per_connection = 16
                    max_resolved_addresses = 8
                    http_header_bytes = 16384
                    relay_byte_limit = "unlimited"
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
                    """.formatted(quote(tool), backend));
            try (var resource = RuntimeContract.class.getResourceAsStream("/permission-ceiling-shared.toml");
                 var review = Cageforge.permissionRequest(
                         new String(resource.readAllBytes(), StandardCharsets.UTF_8), "review", new RuntimeContext(root))) {
                var operations = review.getFilesystem().stream()
                        .filter(rule -> rule.getSecond().equals(app.toString()))
                        .map(rule -> rule.getFirst()).toList();
                if (!operations.equals(List.of("read"))) throw new AssertionError("Effective review " + operations);
            }
            try (var owner = PolicyCeiling.builder().networkLimits(new NetworkLimits(1L << 30, 4)).build();
                 var runtime = Cageforge.fromTomlFile(profile, null, null, owner);
                 var session = runtime.start()) {
                if (!SESSION_GATEWAY.equals(runtime.getGateway())) throw new AssertionError(runtime.getGateway());
                checkSessionGateway(session);
                checkNetworkLimits(owner, runtime, session);
                checkReuse(profile, tool, reports, session);
                checkOptions(session, tool.toString(), "mxc".equals(backend));
                checkSession(session, tool.toString(), reports);
                if (!new NetworkLimits(500L << 20, 2).equals(session.getNetworkLimits())) {
                    throw new AssertionError("Path approval changed session limits");
                }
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

    private static void checkReuse(Path profile, Path tool, Path reports, Session sibling) throws Exception {
        var read = CommandRequest.of(tool.toString(), "read", reports.resolve("job.log").toString())
                .currentDir(tool.getParent());
        var host = new PermissionApprover();
        try (var owner = PolicyCeiling.builder().path(tool.getParent(), Access.READ).path(reports, Access.READ).build();
             var first = Cageforge.fromTomlFile(profile, null, null, owner);
             var second = Cageforge.fromTomlFile(profile, null, null, owner)) {
            var layers = owner.getLayers();
            owner.close();
            owner.close();
            if (!layers.get(0).getSource().getFilesystem()) throw new AssertionError("Lost owner snapshot");
            for (var sandbox : List.of(first, second)) {
                try (var ignored = sandbox.command(read).request().path(reports, Access.READ_WRITE).build()) {
                    throw new AssertionError("Lost owner limit");
                } catch (CageforgePermissionException e) {
                    checkedReport(e, "approval_ceiling_exceeded");
                }
            }
            try (var other = second.start()) {
                try (var session = first.start();
                     var request = session.command(read).request().path(reports, Access.READ).build();
                     var foreign = other.command(read).request().path(reports, Access.READ).build()) {
                    request.check();
                    try (var decision = host.approve(request, PermissionScope.LAUNCH)) {
                        try {
                            foreign.run(decision);
                            throw new AssertionError("Transferred an approval between sessions");
                        } catch (CageforgePermissionException e) {
                            checkedReport(e, "approval_foreign_grant");
                        }
                    }
                    try (var decision = host.approve(request, PermissionScope.LAUNCH)) {
                        expect(request.run(decision), 0, VERIFIED);
                        try {
                            request.run(decision);
                            throw new AssertionError("Reused a spent grant");
                        } catch (CageforgePermissionException e) {
                            checkedReport(e, "approval_grant_used");
                        }
                    }
                    expect(session.command(read).output(), 7, "");
                    checkSessionGateway(session);
                    try (var change = session.request().path(reports, Access.READ).build();
                         var decision = host.approve(change, PermissionScope.SESSION)) {
                        session.apply(decision);
                    }
                    checkSessionGateway(session);
                    try (var ignored = host.approve(request, PermissionScope.LAUNCH)) {
                        throw new AssertionError("Approved a request for the previous policy");
                    } catch (CageforgePermissionException e) {
                        checkedReport(e, "approval_stale_request");
                    }
                    var permitted = CompletableFuture.supplyAsync(() -> session.command(read).output());
                    expect(other.command(read).output(), 7, "");
                    expect(permitted.join(), 0, VERIFIED);
                    checkSessionGateway(session);
                }
                expect(other.command(read).output(), 7, "");
            }
        }
        expect(sibling.command(read).output(), 7, "");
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
        var app = Path.of(tool).getParent();
        var invocation = CommandRequest.of(args).currentDir(app).disableTimeout().backendDefaultTimeout();
        session.command(invocation).check();
        expect(session.command(invocation).output(), 0, String.join("\0", args.subList(2, args.size())) + "\0");
        var env = List.of(tool, "env", VARIABLE);
        var independent = CommandRequest.of(env).currentDir(app).environmentBase(EnvironmentBase.CORE)
                .envFilter("SECRET_*", EnvironmentFilterAction.EXCLUDE);
        expect(session.command(independent.env(VARIABLE, "override")).output(), 0, "override");
        expect(session.command(independent).output(), 7, "");
        if (session.command(independent).status().getExitCode() != 7) throw new AssertionError("Lost default status");
        try {
            session.command(independent.stdout(StdioMode.PIPE)).status();
            throw new AssertionError("Explicit pipe was ignored");
        } catch (CageforgeConfigurationException e) {
            checkedReport(e, "command_incompatible_streams");
        }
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
        var read = CommandRequest.of(tool, "read", path).currentDir(Path.of(tool).getParent());
        expect(session.command().output(), 0, "application");
        expect(session.command(read).output(), 7, "");
        for (Access access : List.of(Access.READ, Access.DENY)) {
            boolean grant = access == Access.READ;
            var deferred = session.command(read);
            // The service starts a fresh descendant only after the policy changes.
            try (var old = session.command(List.of(tool, "read-after-stdin", path))
                    .stdin(StdioMode.PIPE).stdout(StdioMode.PIPE).stderr(StdioMode.PIPE)
                    .timeout(Duration.ofSeconds(60)).spawn()) {
                if (old.getStdout().read() != 'R' || session.isIdle()) throw new AssertionError("Service not ready");
                checkSessionGateway(session);
                try (var request = session.request().path(reports, access).build();
                     var decision = new PermissionApprover().approve(request, PermissionScope.SESSION)) {
                    session.apply(decision);
                }
                checkSessionGateway(session);
                expect(deferred.output(), grant ? 0 : 7, grant ? VERIFIED : "");
                checkSessionGateway(session);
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
            var result = child.waitFor(Duration.ofSeconds(30));
            if (result == null || !result.equals(child.tryWait()) || !result.equals(child.waitFor())
                    || !result.equals(child.waitForAsync().join())) throw new AssertionError("Unstable child result");
            int outcomes = (result.getTerminated() ? 1 : 0) + (result.getExitCode() != null ? 1 : 0)
                    + (result.getSignal() != null ? 1 : 0);
            if (outcomes != 1) throw new AssertionError("Ambiguous child result " + result);
        }
        session.close(Duration.ofSeconds(30));
        session.close(Duration.ofSeconds(30));
    }

    private static void expect(Output result, int code, String text) {
        if (result.getExitCode() != code || result.getStatus().getTerminated() || result.getSignal() != null
                || !Arrays.equals(result.getStdout(), text.getBytes(StandardCharsets.UTF_8))
                || result.getStderr().length != 0 || result.getStdoutTruncated() || result.getStderrTruncated()) {
            throw new AssertionError("Unexpected status or bytes for fixture command");
        }
    }
}
