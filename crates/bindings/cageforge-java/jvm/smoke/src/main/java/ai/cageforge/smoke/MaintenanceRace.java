// SPDX-License-Identifier: Apache-2.0

package ai.cageforge.smoke;

import ai.cageforge.Cageforge;
import ai.cageforge.CageforgeWindowsSetupException;
import ai.cageforge.Session;
import ai.cageforge.WindowsSetup;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

/** Share an ACL session fixture and a settings revision with Python and Rust. */
final class MaintenanceRace {
    private MaintenanceRace() {}

    private static void checkAccess(Session session, Path root) {
        var tool = root.resolve("app/binding-process.exe").toString();
        var read = session.command(List.of(tool, "read", root.resolve("app/allowed").toString())).output();
        var denied = session.command(List.of(tool, "read", root.resolve("private/denied").toString())).output();
        if (read.getExitCode() != 0 || !"shared".equals(new String(read.getStdout(), StandardCharsets.UTF_8))
                || denied.getExitCode() != 7 || denied.getStdout().length != 0) {
            throw new AssertionError("ACL isolation changed during maintenance");
        }
    }

    public static void main(String[] args) throws Exception {
        var root = Path.of("").toAbsolutePath();
        try (var sandbox = Cageforge.fromTomlFile(root.resolve("profile.toml")); var session = sandbox.start()) {
            checkAccess(session, root);
            var status = WindowsSetup.maintenance();
            if (status.getIssue() != null || status.getSettings().getUnusedDays() != 30) {
                throw new AssertionError("unexpected initial settings");
            }
            System.out.println("ready");
            var input = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
            if (!"update".equals(input.readLine())) throw new AssertionError("missing race signal");
            String result;
            try {
                var saved = WindowsSetup.updateMaintenance(status.getSettings().withUnusedDays(12));
                if (saved.getSettings().getUnusedDays() != 12) throw new AssertionError("lost Java update");
                result = "saved";
            } catch (CageforgeWindowsSetupException failure) {
                RuntimeContract.checkedReport(failure, "windows_setup_maintenance_conflict");
                result = "conflict";
            }
            checkAccess(session, root);
            System.out.println(result + " " + WindowsSetup.maintenance().getSettings().getUnusedDays());
        }
    }
}
