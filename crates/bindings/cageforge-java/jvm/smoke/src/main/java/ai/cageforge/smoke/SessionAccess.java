// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.smoke;

import ai.cageforge.Access;
import ai.cageforge.Cageforge;
import ai.cageforge.CageforgePermissionException;
import ai.cageforge.PermissionApprover;
import ai.cageforge.PermissionScope;
import ai.cageforge.RuntimeContext;
import ai.cageforge.Session;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public final class SessionAccess {
    private SessionAccess() {}

    static void verifyPreflight(RuntimeContext context, Path program) {
        String policy = """
                default_profile = "review"
                [profiles.review.approval]
                mode = "preflight"
                persistence = "persistent"
                """;
        var host = new PermissionApprover();
        try (var sandbox = Cageforge.fromToml(policy, null, context);
             var name = sandbox.command(List.of("reader")).request().build();
             var exact = sandbox.command(List.of(program.toString())).request().build()) {
            if (name.canRemember() || !exact.canRemember()) throw new AssertionError("wrong program identity");
            try (var unexpected = host.approve(name, PermissionScope.PERSISTENT)) {
                throw new AssertionError("a name alone cannot identify a persistent grant");
            } catch (CageforgePermissionException expected) {
                if (!expected.getMessage().contains("approval_scope_mismatch")) throw expected;
            }
            try (var once = host.approve(name, PermissionScope.LAUNCH);
                 var saved = host.approve(exact, PermissionScope.PERSISTENT)) {
                if (once.getScope() != PermissionScope.LAUNCH || saved.getScope() != PermissionScope.PERSISTENT) {
                    throw new AssertionError("wrong approval scope");
                }
            }
        }
    }

    private static void read(Session session, List<String> argv, boolean allowed) throws Exception {
        try (var child = session.launchProcess(argv)) {
            String text = new String(child.getInputStream().readAllBytes()).trim();
            if ((child.waitFor() == 0) != allowed || !text.equals(allowed ? "verified" : "")) {
                throw new AssertionError("unexpected access to reports");
            }
        }
    }

    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("cageforge-access-").toRealPath();
        Path project = Files.createDirectory(root.resolve("work"));
        Path reports = Files.createDirectory(root.resolve("reports"));
        Path file = Files.writeString(reports.resolve("input.txt"), "verified\n");
        var argv = System.getProperty("os.name").startsWith("Windows")
                ? List.of("C:\\Windows\\System32\\findstr.exe", "verified", file.toString())
                : List.of("/bin/cat", file.toString());
        String profile = """
                default_profile = "agent"
                [profiles.agent.approval]
                mode = "on-demand"
                [profiles.agent.command]
                program = '%s'
                [profiles.agent.filesystem]
                system = "standard"
                paths = [{path = ".", access = "read"}]
                [profiles.agent.platforms.windows]
                backend = "%s"
                [profiles.agent.platforms.windows.local_ipc]
                windows_named_pipe_mode = "os_policy"
                """.formatted(argv.get(0), args[0]);
        var host = new PermissionApprover();
        try (var sandbox = Cageforge.fromToml(profile, null, new RuntimeContext(project));
             var session = sandbox.start();
             var sibling = sandbox.start()) {
            var missing = List.of(project.resolve("missing-program").toString());
            try (var request = session.command(missing).request().path(reports, Access.READ).build()) {
                throw new AssertionError("reviewed a missing program");
            } catch (CageforgePermissionException expected) {
                if (!expected.getMessage().contains("approval_program_not_found")) throw expected;
            }
            read(session, argv, false);
            try (var request = session.command(argv).request().path(reports, Access.READ).build();
                 var grant = host.approve(request, PermissionScope.LAUNCH)) {
                if (request.getReason() != null || !argv.equals(request.getArgv())) throw new AssertionError();
                if (!request.canRemember() || grant.getScope() != PermissionScope.LAUNCH) throw new AssertionError();
                String review = request.getReviewJson();
                if (!review.contains("\"target\":\"command\"") || !review.contains("\"proposed\"")
                        || review.contains("\"reason\"")) throw new AssertionError(review);
                var result = request.run(grant);
                if (result.getExitCode() != 0 || !new String(result.getStdout()).trim().equals("verified")) {
                    throw new AssertionError("approved read failed");
                }
                try {
                    grant.getScope();
                    throw new AssertionError("scope returned for a consumed grant");
                } catch (CageforgePermissionException expected) {
                    if (!expected.getMessage().contains("approval_grant_used")) throw expected;
                }
                try {
                    request.run(grant);
                    throw new AssertionError("grant used twice");
                } catch (CageforgePermissionException expected) {
                    if (!expected.getMessage().contains("approval_grant_used")) throw expected;
                }
            }
            read(session, argv, false);
            try (var request = session.request().path(reports, Access.READ).reason(null).build();
                 var grant = host.approve(request, PermissionScope.SESSION)) {
                if (!request.getReviewJson().contains("future-commands")) throw new AssertionError();
                session.apply(grant);
            }
            read(session, argv, true);
            read(sibling, argv, false);
            if (!session.waitIdle(30_000) || !session.isIdle()) throw new AssertionError();
            session.close(30_000);
            read(sibling, argv, false);
        } finally {
            Files.deleteIfExists(file);
            Files.deleteIfExists(reports);
            Files.deleteIfExists(project);
            Files.deleteIfExists(root);
        }
        System.out.println("JVM " + args[0] + " session access OK");
    }
}
