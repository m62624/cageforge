// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.examples;

import ai.cageforge.Access;
import ai.cageforge.Cageforge;
import ai.cageforge.CageforgeConfigurationException;
import ai.cageforge.CageforgeLaunchException;
import ai.cageforge.CageforgePermissionException;
import ai.cageforge.DomainAccess;
import ai.cageforge.FilesystemCapability;
import ai.cageforge.FilesystemOperation;
import ai.cageforge.NetworkRoute;
import ai.cageforge.Output;
import ai.cageforge.PermissionApprover;
import ai.cageforge.PermissionChange;
import ai.cageforge.PermissionMode;
import ai.cageforge.PermissionScope;
import ai.cageforge.PolicyCeiling;
import ai.cageforge.RequestTarget;
import ai.cageforge.RuntimeContext;
import ai.cageforge.Session;
import ai.cageforge.StdioMode;
import ai.cageforge.WindowsSetup;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/** Run with permission-ceiling.toml as a classpath resource or pass its path as the first argument. */
public final class SessionPolicy {
    private SessionPolicy() {}

    public static void main(String[] args) throws Exception {
        var root = Files.createTempDirectory("cageforge java ").toRealPath();
        var config = root.resolve("agent.toml");
        var app = root.resolve("app");
        var reports = root.resolve("reports");
        var secret = root.resolve("private");
        var log = root.resolve("trace.jsonl");
        var dirs = List.of(app, reports, secret);
        try {
            if (args.length > 0) {
                Files.copy(Path.of(args[0]), config);
            } else {
                try (var source = SessionPolicy.class.getResourceAsStream("/permission-ceiling.toml")) {
                    if (source == null) throw new IllegalStateException("Supply the example TOML file");
                    Files.copy(source, config);
                }
            }
            for (var dir : dirs) {
                Files.createDirectory(dir);
                Files.writeString(dir.resolve("job.log"), "error " + dir.getFileName() + "\n");
            }
            String tool = WindowsSetup.isSupported() ? "C:\\Windows\\System32\\findstr.exe" : "/usr/bin/grep";
            var argv = List.of(tool, "error", reports.resolve("job.log").toString());
            checkPackage(config, root, app, tool);
            if (Boolean.getBoolean("cageforge.examples.reviewOnly")) return;

            var host = new PermissionApprover();
            try (var owner = PolicyCeiling.fromTomlFile(config, "owner");
                 var sandbox = Cageforge.fromTomlFile(config, "agent", null, owner);
                 var session = sandbox.start();
                 var sibling = sandbox.start()) {
                session.command().check();
                marker(session.command().output(), "app");
                denied(session.command(argv).output());
                var privateArgs = List.of(tool, "error", secret.resolve("job.log").toString());
                denied(session.command(privateArgs).output());
                try (var declined = session.request().path(reports, Access.READ).build()) {
                    require(!declined.getAdditional().getFilesystem().isEmpty());
                    // Decline by closing without approval.
                }
                denied(session.command(argv).output());
                try (var request = session.command(argv).currentDir(app).env("LANG", "C")
                        .envRemove("RUST_LOG").timeout(Duration.ofSeconds(10))
                        .stdin(StdioMode.NULL).stdout(StdioMode.PIPE).stderr(StdioMode.PIPE)
                        .request().path(Path.of("reports"), Access.READ).build()) {
                    request.check();
                    require(request.getArgv().equals(argv));
                    require(request.getTarget() == RequestTarget.COMMAND);
                    require(request.getTimeout().equals(Duration.ofSeconds(10)));
                    require(request.getScopes().contains(PermissionScope.LAUNCH));
                    require(request.getRevoked().getFilesystem().isEmpty());
                    require(request.getChanges().equals(List.of(
                            new PermissionChange.Filesystem(reports, Access.DENY, Access.READ))));
                    try (var grant = host.approve(request, PermissionScope.LAUNCH)) {
                        marker(request.run(grant, log), "reports");
                    }
                }
                denied(session.command(argv).output());
                long expiresAt = Instant.now().plusSeconds(120).getEpochSecond();
                try (var proposal = session.command(argv).stdin(StdioMode.PIPE)
                        .stdout(StdioMode.PIPE).stderr(StdioMode.PIPE)
                        .request().path(reports, Access.READ).build();
                     var request = proposal.withExpiry(expiresAt);
                     var grant = host.approve(request, PermissionScope.LAUNCH)) {
                    require(Long.valueOf(expiresAt).equals(grant.getExpiresAt()));
                    try (var child = request.spawn(grant)) {
                        child.getStdin().close();
                        var bytes = child.getStdout().readAllBytes();
                        require(child.getStderr().readAllBytes().length == 0);
                        require(child.waitFor().getExitCode() == 0);
                        require(new String(bytes, StandardCharsets.UTF_8).strip().equals("error reports"));
                    }
                }
                denied(session.command(argv).output());
                denied(sandbox.oneShot().command(argv).output());
                apply(session, host, reports, Access.DENY, Access.READ);
                marker(session.command(argv).output(), "reports");
                denied(sibling.command(argv).output());
                denied(sandbox.oneShot().command(argv).output());
                apply(session, host, reports, Access.READ, Access.DENY);
                denied(session.command(argv).output());
                marker(session.command().output(), "app");
                denied(session.command(privateArgs).output());
                require(session.waitIdle(Duration.ofSeconds(10)));
                session.close(Duration.ofSeconds(10));
            }
            System.out.println("java-session-policy=ok");
        } finally {
            for (var dir : dirs) {
                Files.deleteIfExists(dir.resolve("job.log"));
                Files.deleteIfExists(dir);
            }
            Files.deleteIfExists(config);
            Files.deleteIfExists(log);
            Files.deleteIfExists(root);
        }
    }

    private static void checkPackage(Path file, Path root, Path app, String tool) throws Exception {
        Cageforge.verifyPackagedHelpers();
        var helpers = root.resolve("absent-helpers");
        var manager = Cageforge.helpers().directory(helpers);
        require(manager.status() == null && !manager.hasEmbedded());
        require(manager.automatic() == null && manager.releaseUrl().startsWith("https://"));
        require(!Files.exists(helpers));
        String text = Files.readString(file);
        try {
            Cageforge.checkToml(text);
            throw new AssertionError("Missing context accepted");
        } catch (CageforgeConfigurationException expected) {
            require(expected.getDiagnostic().getField() != null);
        }
        var context = new RuntimeContext(root);
        try (var ceiling = PolicyCeiling.fromToml(text, "owner", context)) {
            Cageforge.checkToml(text, "agent", context, ceiling);
        }
        var argv = List.of(tool, "", "space and \u03bb", "quotes \" \\", "private-argument");
        var reports = root.resolve("reports");
        var preflight = Cageforge.builder().approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND);
        if (WindowsSetup.isSupported()) preflight.windowsOsPipes();
        try (var preview = preflight.build(context);
             var request = preview.command(argv).currentDir(Path.of("app")).request()
                     .path(Path.of("reports"), Access.READ).build()) {
            require(app.equals(request.getCurrentDir()));
            require(request.getAdditional().getFilesystem().equals(List.of(
                    new FilesystemCapability(FilesystemOperation.READ, reports.toString()))));
        }
        var owner = PolicyCeiling.builder().path(app, Access.READ).net("example.org:443", DomainAccess.ALLOW);
        var profile = Cageforge.builder().path(app, Access.READ).approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND);
        if (WindowsSetup.isSupported()) {
            owner.windowsOsPipes().windowsOsSockets();
            profile.windowsOsPipes().windowsOsSockets();
        }
        try (var limits = owner.build(); var sandbox = profile.ceiling(limits).build(context)) {
            var selected = sandbox.oneShot();
            var command = selected.command(argv).currentDir(app).env("TEST", "secret-value")
                    .envRemove("TEST").timeout(Duration.ofMillis(1234));
            var alias = selected.command(argv);
            var pending = command.request();
            command.disableTimeout();
            try (var request = pending.build()) {
                require(argv.equals(request.getArgv()));
                require(request.getTimeout().equals(Duration.ofMillis(1234)));
                require(!request.getReviewJson().contains("private-argument"));
                require(!request.getReviewJson().contains("secret-value"));
                require(request.getCurrent().equals(request.getProposed()));
            }
            try (var ignored = alias.request().build()) {
                throw new AssertionError("OneShot reused through a saved builder");
            } catch (CageforgeLaunchException expected) {
                // A second attempt cannot start a command.
            }
            try (var review = sandbox.command(argv).request().net("example.org:443", DomainAccess.ALLOW).build()) {
                require(review.getCurrent().getRoute() == NetworkRoute.OFFLINE);
                require(review.getProposed().getRoute() == NetworkRoute.PROXY);
                require(review.getChanges().equals(List.of(new PermissionChange.Domain(
                        "example.org:443", DomainAccess.DENY, DomainAccess.ALLOW))));
            }
            for (String invalid : List.of("bad" + (char) 0, "bad" + (char) 0xd800)) {
                try (var ignored = sandbox.command(List.of(tool, invalid)).request().build()) {
                    throw new AssertionError("Invalid argument accepted");
                } catch (CageforgeConfigurationException expected) {
                    require(expected.getMessage().contains("argv"));
                }
            }
            try (var ignored = sandbox.command(argv).request().path(app, Access.READ_WRITE).build()) {
                throw new AssertionError("Exceeded the owner's limit");
            } catch (CageforgePermissionException expected) {
                require("approval_ceiling_exceeded".equals(expected.getDiagnostic().getCode()));
                require("authorize".equals(expected.getDiagnostic().getStage()));
            }
        }
        System.out.println("java-package-review=ok");
    }

    private static void apply(Session session, PermissionApprover host, Path path, Access before, Access after) {
        try (var request = session.request().path(path, after).reason(null).build()) {
            require(request.getTarget() == RequestTarget.FUTURE_COMMANDS);
            require(request.getScopes().equals(List.of(PermissionScope.SESSION)));
            require(request.getChanges().equals(List.of(new PermissionChange.Filesystem(path, before, after))));
            var changes = after == Access.READ ? request.getAdditional() : request.getRevoked();
            require(changes.getFilesystem().stream().anyMatch(c -> c.getOperation() == FilesystemOperation.READ));
            try (var grant = host.approve(request, PermissionScope.SESSION)) {
                session.apply(grant);
            }
        }
    }

    private static void denied(Output output) {
        require(output.getExitCode() != null && output.getExitCode() != 0 && output.getStdout().length == 0);
    }

    private static void marker(Output output, String directory) {
        require(Integer.valueOf(0).equals(output.getExitCode()));
        require(!output.getStdoutTruncated() && !output.getStderrTruncated());
        require(new String(output.getStdout(), StandardCharsets.UTF_8).strip().equals("error " + directory));
    }

    private static void require(boolean condition) {
        if (!condition) throw new AssertionError("Unexpected command or policy result");
    }
}
