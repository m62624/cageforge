// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.smoke;

import ai.cageforge.Cageforge;
import ai.cageforge.WindowsSetup;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

/** Run only compiled examples from the distribution, each in a clean working directory. */
final class ExampleChecks {
    private ExampleChecks() {}

    static void run(String[] args) throws Exception {
        var metadata = new Properties();
        try (var stream = resource("examples.properties")) {
            metadata.load(stream);
        }
        Path jar = Path.of(Cageforge.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        verify(jar, metadata.getProperty("package.sha256"));
        Path binary = RuntimeContract.binary(args);
        verify(binary, metadata.getProperty("process.sha256"));
        boolean windows = WindowsSetup.isSupported();
        String target = Cageforge.nativeTarget();
        String backend = windows ? WindowsSetup.status().getSelectedBackend().name().toLowerCase(Locale.ROOT)
                : target.split("-")[0];
        var engines = "mxc".equals(backend) ? List.of("acl", "mxc") : List.of(backend);
        for (String engine : engines) RuntimeContract.run(binary, windows ? engine : "acl");

        for (String language : List.of("java", "kotlin")) {
            var examples = new ArrayList<String>();
            for (String key : metadata.stringPropertyNames().stream().sorted().toList()) {
                if (!key.startsWith(language + ".")) continue;
                String operation = key.substring(language.length() + 1);
                if (!windows && ("setup".equals(operation) || "maintenance".equals(operation))) continue;
                String[] fields = metadata.getProperty(key).split("\\|", 2);
                execute(fields[0], operation, fields[1]);
                String source = metadata.getProperty("source." + key);
                examples.add(append(source, "\"status\":\"passed\""));
            }
            var runtime = engines.stream().map(engine -> metadata.getProperty("runtime." + language + "." + engine)).toList();
            String header = metadata.getProperty("header." + language + "." + backend)
                    .replace("-ARCH", target.substring(target.indexOf('-')));
            System.out.println(append(header, "\"examples\":[" + String.join(",", examples) +
                    "],\"runtime\":[" + String.join(",", runtime) + "]"));
            System.out.println(language + "-example-report=ok");
        }
    }

    private static String append(String json, String fields) {
        return json.substring(0, json.length() - 1) + "," + fields + "}";
    }

    private static void verify(Path file, String expected) throws Exception {
        var digest = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file));
        if (!HexFormat.of().formatHex(digest).equals(expected)) throw new AssertionError("Wrong artifact " + file);
    }

    private static InputStream resource(String name) {
        var stream = ExampleChecks.class.getResourceAsStream("/" + name);
        if (stream == null) throw new AssertionError("Missing example resource " + name);
        return stream;
    }

    private static void execute(String entry, String operation, String marker) throws Exception {
        Path root = Files.createTempDirectory("jvm example ").toRealPath();
        try {
            if ("read".equals(operation)) {
                Files.writeString(root.resolve("job.log"), "start\nready\ndone\n");
                try (var profile = resource("search.toml")) {
                    Files.copy(profile, root.resolve("search.toml"));
                }
            } else if ("approve".equals(operation) || "decline".equals(operation)) {
                Path work = Files.createDirectory(root.resolve("work"));
                Path reports = Files.createDirectory(root.resolve("reports"));
                Files.writeString(reports.resolve("job.log"), "error missing report\r\n");
                try (var profile = resource("permission-on-demand.toml")) {
                    Files.copy(profile, work.resolve("permission-on-demand.toml"));
                }
            }
            Path log = root.resolve("result.txt");
            var command = "session-policy".equals(operation) || "read".equals(operation)
                    ? Main.consumer(entry) : Main.consumer(entry, operation);
            var child = command.directory(root.toFile()).redirectError(ProcessBuilder.Redirect.INHERIT)
                    .redirectOutput(log.toFile()).start();
            if (!child.waitFor(240, TimeUnit.SECONDS)) {
                child.destroyForcibly().waitFor();
                throw new AssertionError(entry + " timed out");
            }
            var lines = Files.readAllLines(log, StandardCharsets.UTF_8);
            boolean matches = "read".equals(operation)
                    ? lines.equals(marker.lines().toList())
                    : !lines.isEmpty() && lines.get(lines.size() - 1).equals(marker);
            if ("session-policy".equals(operation)) {
                boolean noPsec = WindowsSetup.isSupported() && "1".equals(System.getenv("CAGEFORGE_TEST_EXPECT_NO_PSEC"));
                String subnet = noPsec ? "session-subnet=offline" : "session-subnet=ok";
                var observed = lines.stream().filter(line -> line.startsWith("session-subnet=")).toList();
                if (!observed.equals(List.of(subnet))) {
                    throw new AssertionError(entry + " expected " + subnet + ", got " + lines);
                }
            }
            if (child.exitValue() != 0 || !matches) {
                throw new AssertionError(entry + " " + operation + " expected " + marker + ", got " + lines);
            }
            lines.forEach(System.out::println);
        } finally {
            try (var files = Files.walk(root)) {
                for (Path path : files.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
            }
        }
    }
}
