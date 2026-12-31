// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.smoke;

import ai.cageforge.Access;
import ai.cageforge.Cageforge;
import ai.cageforge.CageforgeConfigurationException;
import ai.cageforge.CageforgeInitializationException;
import ai.cageforge.CageforgePermissionException;
import ai.cageforge.CommandRequest;
import ai.cageforge.DomainAccess;
import ai.cageforge.DomainMode;
import ai.cageforge.EnvironmentBase;
import ai.cageforge.EnvironmentFilterAction;
import ai.cageforge.LocalNetworkAccess;
import ai.cageforge.NetworkMode;
import ai.cageforge.NetworkRoute;
import ai.cageforge.PermissionApprover;
import ai.cageforge.PermissionMode;
import ai.cageforge.PermissionScope;
import ai.cageforge.PermissionStore;
import ai.cageforge.PolicyCeiling;
import ai.cageforge.RevokeResult;
import ai.cageforge.RuntimeContext;
import ai.cageforge.SystemPaths;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

/** Review the composed policy through the packaged JNI library without launching a process. */
final class ReviewContract {
    static final List<String> TEMPLATE_NAMES = List.of(
            "read-only", "read-write", "network", "on-demand", "preflight", "ceiling", "gateway", "network-cidr");
    private static final String HOST = "api.example.org:443";
    private static final String NAME = "CAGEFORGE_VAR";
    private static final String VALUE = "private-value";

    private ReviewContract() {}

    static void checkSubnet(RuntimeContext context) {
        String subnet = "192.168.0.0/24:443";
        String v6 = "[fd12:3456::/48]:8000-8099";
        var allow = DomainAccess.ALLOW;
        try (var owner = PolicyCeiling.builder().net(subnet, allow).net(v6, allow).build(context);
             var sandbox = Cageforge.builder().approval(PermissionMode.PREFLIGHT_AND_ON_DEMAND)
                     .net("192.168.0.0/25:443", allow).ceiling(owner).build(context)) {
            try (var request = sandbox.command(List.of("client")).request().net(subnet, allow).build();
                 var ipv6 = sandbox.command(List.of("client")).request().net("[FD12:3456:0::/48]:8000-8099", allow).build()) {
                if (!request.getAdditional().getNetwork().equals(List.of("192.168.0.128/25:443"))
                        || !request.getReviewJson().contains("\"network_request\"")
                        || !ipv6.getAdditional().getNetwork().equals(List.of(v6))) {
                    throw new AssertionError("Incorrect CIDR review or coverage");
                }
            }
            try (var ignored = sandbox.command(List.of("client")).request().net("192.168.0.0/16:443", allow).build()) {
                throw new AssertionError("Request exceeded the owner's subnet");
            } catch (CageforgePermissionException expected) {
                if (!"approval_ceiling_exceeded".equals(expected.getCode())) throw expected;
            }
            try (var ignored = sandbox.command(List.of("client")).request().net("192.168.0.17/28:443", allow).build()) {
                throw new AssertionError("Host bits were silently rounded");
            } catch (CageforgeConfigurationException expected) {
                if (!"policy_cidr_host_bits".equals(expected.getCode())) throw expected;
            }
        }
    }

    static void checkTemplates(RuntimeContext context) throws IOException {
        checkSubnet(context);
        List<String> names = Cageforge.templateNames();
        if (!names.equals(TEMPLATE_NAMES)) {
            throw new AssertionError("Unexpected TOML catalog order " + names);
        }
        try {
            names.clear();
            throw new AssertionError("Mutable TOML catalog");
        } catch (UnsupportedOperationException expected) {
            // Java callers receive an immutable list.
        }
        for (String name : names) {
            String source = Cageforge.templateToml(name);
            try (var expected = ReviewContract.class.getResourceAsStream("/templates/" + name + ".toml")) {
                if (expected == null || !Arrays.equals(expected.readAllBytes(), source.getBytes(StandardCharsets.UTF_8))) {
                    throw new AssertionError("Packaged TOML differs from the shared example " + name);
                }
            }
            if (!Cageforge.profileNames(source).equals(List.of(name)) || Cageforge.profileDescription(source) == null) {
                throw new AssertionError("Unexpected profile or missing description in " + name);
            }
            Cageforge.checkToml(source, null, context);
        }
        for (String name : List.of("development", "build", "direct", "proxy", "unknown")) {
            try {
                Cageforge.templateToml(name);
                throw new AssertionError("Accepted unknown template " + name);
            } catch (CageforgeConfigurationException expected) {
                if (!"configuration_error".equals(expected.getCode())) throw expected;
            }
        }
    }

    static void verify(RuntimeContext context) throws IOException {
        Path app = Files.createDirectory(context.getCurrentDirectory().resolve("app"));
        try {
            checkHelperDirectory(app);
            checkCeiling(context, app);
            checkBuilder(context, app);
            checkStoredLaunch(context, app);
            checkRanges(context, app);
            checkProfiles(context, app);
        } finally {
            Files.delete(app);
        }
    }

    record ProfileCase(String name, String description, int connections, long dnsTimeoutMs) {}

    static String fixture(String extension) throws IOException {
        try (var input = ReviewContract.class.getResourceAsStream("/profile-selection." + extension)) {
            if (input == null) throw new IOException("Missing shared profile fixture");
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    static List<ProfileCase> profileCases() throws IOException {
        return fixture("tsv").lines().skip(1).map(row -> {
            String[] cells = row.split("\t");
            String name = switch (cells[0]) {
                case "<omitted>" -> null;
                case "<empty>" -> "";
                default -> cells[0];
            };
            return new ProfileCase(name, cells[1], Integer.parseInt(cells[2]), Long.parseLong(cells[3]));
        }).toList();
    }

    static void checkMxcCeiling(RuntimeContext context) throws IOException {
        // Only the inherited ceiling contains a glob. Keep MXC explicit for both checks.
        String mxc = fixture("toml").replace("backend = \"acl\"", "backend = \"mxc\"");
        String exact = mxc.replace("glob = \"app/**/*.secret\"", "path = \"app/file.secret\"");
        Cageforge.checkToml(exact, "alternate", context);
        try {
            Cageforge.checkToml(mxc, "alternate", context);
            throw new AssertionError("MXC accepted a glob in an inherited ceiling");
        } catch (CageforgeConfigurationException failure) {
            var report = RuntimeContract.checkedReport(failure, "windows_mxc_glob_unsupported");
            if (!"prepare_filesystem".equals(report.getOperation())) throw failure;
        }
    }

    private static void checkProfiles(RuntimeContext host, Path directory) throws IOException {
        String source = fixture("toml");
        Path file = Files.writeString(directory.resolve("shared.toml"), source);
        try {
            for (var expected : profileCases()) {
                String name = expected.name();
                Cageforge.checkTomlFile(file, name);
                if (!expected.description().equals(Cageforge.profileDescription(source, name))) {
                    throw new AssertionError("Wrong profile selected");
                }
                try (var local = Cageforge.fromTomlFile(file, name);
                     var override = Cageforge.fromTomlFile(file, name, host);
                     var command = local.command().request().build();
                     var bound = override.command().request().build();
                     var review = Cageforge.permissionRequest(source, name, host)) {
                    if (!directory.resolve("app/command").equals(command.getCurrentDir())
                            || !host.getCurrentDirectory().resolve("app/command").equals(bound.getCurrentDir())
                            || !review.getFilesystem().equals(bound.getFilesystem())
                            || local.getNetworkLimits().getConnections() != expected.connections()
                            || local.getGateway().getDnsTimeout().toMillis() != expected.dnsTimeoutMs()) {
                        throw new AssertionError("Incorrect profile base or inherited limits");
                    }
                }
            }
            try {
                Cageforge.checkTomlFile(file, "missing");
                throw new AssertionError("Unexpected fallback to the default profile");
            } catch (CageforgeConfigurationException failure) {
                if (!"unknown_profile".equals(failure.getCode()) || !file.toString().equals(failure.getConfigPath())) {
                    throw failure;
                }
            }
        } finally {
            Files.delete(file);
        }
    }

    private static void checkHelperDirectory(Path app) {
        // Read-only status rejects traversal on every OS. On Windows, the
        // system directory also gives us a real, independently owned location.
        checkUnsafePath(app.resolve(".."), false);
        if (java.io.File.separatorChar == '\\') {
            checkUnsafePath(Path.of(System.getenv("SystemRoot"), "System32"), true);
        }
    }

    private static void checkUnsafePath(Path path, boolean ownerMismatch) {
        try (var status = Cageforge.helpers().directory(path).status()) {
            throw new AssertionError("Accepted an unsafe helper directory: " + status.getDirectory());
        } catch (CageforgeInitializationException failure) {
            var report = failure.getDiagnostic();
            if (report == null || !"helper_unsafe_path".equals(report.getCode())) {
                throw failure;
            }
            if (ownerMismatch) {
                if (report.getCauses().size() != 1
                        || !"owner_directory_owner_mismatch".equals(report.getCauses().get(0).getCode())
                        || report.getHint() == null || !report.getHint().contains("non-elevated terminal")) {
                    throw failure;
                }
            } else if (!report.getCauses().isEmpty() || report.getHint() != null) {
                throw new AssertionError("Traversal was mistaken for an ownership problem", failure);
            }
        }
    }

    private static void checkCeiling(RuntimeContext context, Path app) {
        String profile = """
                default_profile = "review"
                [profiles.review.command]
                program = "tool"
                [profiles.review.approval]
                mode = "preflight"
                [profiles.review.filesystem]
                paths = [{ path = "app", access = "read" }]
                """;
        String manifest = "ab".repeat(32);
        try (var omitted = PolicyCeiling.builder().offline().build(context);
             var empty = PolicyCeiling.builder().paths(List.of(), Access.READ).offline().build(context);
             var open = Cageforge.permissionRequest(profile, null, context, "host", "1", manifest, null, omitted);
             var closed = Cageforge.permissionRequest(profile, null, context, "host", "1", manifest, null, empty);
             var grant = new PermissionApprover().approve(open, PermissionScope.SESSION)) {
            if (omitted.getLayers().get(0).getSource().getFilesystem()
                    || !empty.getLayers().get(0).getSource().getFilesystem()
                    || open.getFilesystem().stream().noneMatch(f -> f.getFirst().equals("read") && f.getSecond().equals(app.toString()))
                    || closed.getFilesystem().stream().anyMatch(f -> f.getFirst().equals("read") && f.getSecond().equals(app.toString()))) {
                throw new AssertionError("An empty filesystem ceiling must exclude the requested path");
            }
            if (open.getArchitecture().isBlank() || !manifest.equals(open.getManifestDigest())
                    || grant.getScope() != PermissionScope.SESSION || grant.getIssuedAt() <= 0
                    || !grant.isValidAt(grant.getIssuedAt()) || !grant.matches(open) || grant.matches(closed)
                    || !grant.getApproved().getPrograms().equals(List.of("tool"))) {
                throw new AssertionError("Incorrect request identity or approved permissions");
            }
            for (String newline : List.of("\r\n", "\r")) {
                String source = profile.replace("\n", newline);
                Cageforge.checkToml(source, null, context, omitted);
                try (var same = Cageforge.permissionRequest(source, null, context, "host", "1", manifest, null, omitted);
                     var custom = Cageforge.permissionRequest(source, null, context, "host", "1", manifest, manifest, omitted)) {
                    if (!open.getGrantId().equals(same.getGrantId()) || !open.getConfigDigest().equals(same.getConfigDigest())
                            || !grant.matches(same) || !custom.getConfigDigest().equals(manifest) || grant.matches(custom)) {
                        throw new AssertionError("Line endings changed the request or replaced an explicit digest");
                    }
                }
            }
        }
    }

    private static void checkBuilder(RuntimeContext context, Path app) {
        var builder = Cageforge.builder().path(app, Access.READ).approval(PermissionMode.PREFLIGHT)
                .currentDir(app).env(NAME, "old").env(NAME, VALUE).net(HOST, DomainAccess.ALLOW).offline();
        try (var offline = builder.build(context);
             var proxy = builder.net(HOST, DomainAccess.ALLOW).build(context);
             var owner = PolicyCeiling.builder().offline().build(context);
             var sandbox = builder.ceiling(owner).build(context);
             var review = sandbox.command(List.of("tool")).request().build()) {
            var policy = review.getCurrent();
            if (offline.getNetworkRoute() != NetworkRoute.OFFLINE || proxy.getNetworkRoute() != NetworkRoute.PROXY
                    || sandbox.getNetworkRoute() != NetworkRoute.OFFLINE || policy.getRoute() != NetworkRoute.OFFLINE
                    || policy.getRequestedNetworkMode() != NetworkMode.ENABLED
                    || policy.getRequestedDomainMode() != DomainMode.RESTRICTED
                    || policy.getRequestedLocalNetworkAccess() != LocalNetworkAccess.DENY
                    || !policy.getRequestedDomains().get(0).getDomain().equals(HOST)
                    || !policy.getPermissions().getNetwork().isEmpty()) {
                throw new AssertionError("Lost the requested or effective network policy");
            }
            var overrides = review.getEnvironmentOverrides();
            if (!app.equals(review.getCurrentDir()) || review.getEnvironmentBase() != EnvironmentBase.CORE
                    || overrides.size() != 1 || !VALUE.equals(overrides.get(0).getValue())
                    || !review.getEnvironmentFilters().isEmpty() || review.getReviewJson().contains(VALUE)) {
                throw new AssertionError("Incorrect command defaults or exposed environment value");
            }
            var independent = CommandRequest.of("tool").env(NAME, VALUE).envRemove(NAME)
                    .envFilter("SECRET_*", EnvironmentFilterAction.INCLUDE)
                    .envFilter("SECRET_*", EnvironmentFilterAction.EXCLUDE);
            try (var separate = sandbox.command(independent).request().build()) {
                if (independent.getFilters().size() != 1 || independent.getOverrides().size() != 1
                        || independent.getOverrides().get(0).getValue() != null
                        || independent.getFilters().get(0).getAction() != EnvironmentFilterAction.EXCLUDE
                        || !independent.getFilters().equals(separate.getEnvironmentFilters())
                        || separate.getEnvironmentOverrides().get(0).getValue() != null) {
                    throw new AssertionError("Environment getters must show the final edits");
                }
                for (var snapshot : List.of(independent.getFilters(), independent.getOverrides(), overrides)) {
                    try {
                        snapshot.clear();
                        throw new AssertionError("Mutable environment snapshot");
                    } catch (UnsupportedOperationException expected) {
                        // The reviewed command must remain unchanged.
                    }
                }
            }
        }
        for (var conflict : List.of(PolicyCeiling.builder().net(HOST, DomainAccess.ALLOW).offline(),
                PolicyCeiling.builder().offline().net(HOST, DomainAccess.ALLOW))) {
            try (var ignored = conflict.build(context)) {
                throw new AssertionError("Conflicting owner limits");
            } catch (CageforgeConfigurationException expected) {
                // Unlike the sandbox builder, the owner never silently drops a restriction.
            }
        }
        var custom = List.of(app);
        if (!Cageforge.builder().system(custom).system(SystemPaths.STANDARD).toToml()
                .equals(Cageforge.builder().system(SystemPaths.STANDARD).toToml())
                || !Cageforge.builder().system(SystemPaths.MINIMAL).system(custom).toToml()
                .equals(Cageforge.builder().system(custom).toToml())) {
            throw new AssertionError("System paths retained a previous selection");
        }
    }

    private static void checkStoredLaunch(RuntimeContext context, Path app) throws IOException {
        String policy = """
                default_profile = "review"
                [profiles.review.approval]
                mode = "preflight"
                persistence = "persistent"
                """;
        String program = Path.of(ProcessHandle.current().info().command().orElseThrow()).toRealPath().toString();
        Path path = app.resolve("permissions.json");
        try (var sandbox = Cageforge.fromToml(policy, null, context);
             var request = sandbox.command(List.of(program, "first")).request().build();
             var other = sandbox.command(List.of(program, "second")).request().build();
             var saved = new PermissionApprover().approve(request, PermissionScope.PERSISTENT);
             var store = PermissionStore.open(path)) {
            store.put(saved, request);
            var entry = store.listPage().getEntries().get(0);
            try (var found = store.get(request)) {
                if (entry.getScope() != PermissionScope.PERSISTENT || found.getScope() != PermissionScope.PERSISTENT
                        || !entry.getId().equals(request.getGrantId()) || entry.getId().equals(other.getGrantId())
                        || store.revoke(request.getGrantId()) != RevokeResult.REVOKED || store.get(request) != null) {
                    throw new AssertionError("Stored launch identity was not scoped to the reviewed command");
                }
            }
        } finally {
            Files.deleteIfExists(path);
            Files.deleteIfExists(app.resolve("permissions.json.lock"));
        }
    }

    private static void checkRanges(RuntimeContext context, Path app) throws IOException {
        Path path = app.resolve("invalid.toml");
        String owner = "[profiles.app]\nceiling = \"owner\"\n[ceilings.owner.network_limits]\n";
        try {
            for (String source : List.of(owner + "connections = 2147483648", owner + "bytes = 9223372036854775808",
                    "[profiles.app.network.gateway]\nrelay_byte_limit = 9223372036854775808")) {
                Files.writeString(path, source);
                for (Runnable parse : List.<Runnable>of(
                        () -> Cageforge.checkToml(source, "app", context),
                        () -> Cageforge.fromToml(source, "app", context).close(),
                        () -> Cageforge.checkTomlFile(path, "app"),
                        () -> Cageforge.fromTomlFile(path, "app").close(),
                        () -> Cageforge.permissionRequest(source, "app", context).close())) {
                    try {
                        parse.run();
                        throw new AssertionError("Unrepresentable JVM setting passed validation");
                    } catch (CageforgeConfigurationException expected) {
                        if (!expected.getMessage().contains("JVM range")
                                && !expected.getMessage().contains("signed 64-bit range")) throw expected;
                    }
                }
            }
        } finally {
            Files.deleteIfExists(path);
        }
    }
}
