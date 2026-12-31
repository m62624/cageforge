# SPDX-License-Identifier: Apache-2.0
"""Exercise both generated installers against cargo-dist's real simulation."""
import json
import os
from pathlib import Path
import platform
from runpy import run_path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

import installers


class InstallerTemplates(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.manifest = self.root / "manifest.json"
        manifest = json.loads(plan.read_bytes())
        self.version = manifest["releases"][0]["app_version"]
        self.sha = installers.pins(manifest)
        self.sh = self.root / "cageforge-cli-installer.sh"
        self.ps = self.root / "cageforge-cli-installer.ps1"
        manifest["upload_files"] = [str(self.sh), str(self.ps)]
        for path in [self.sh, self.ps, *[self.root / name for name in self.sha]]:
            shutil.copyfile(plan.parent / "distrib" / path.name, path)
        self.manifest.write_text(json.dumps(manifest))

    def test_reject_unknown_templates_before_changing_either(self):
        original = self.sh.read_bytes()
        for path, before, after in [
            (self.ps, b"cageforge-windows-setup.exe", b"wrong.exe"),
            (self.sh, self.version.encode(), b"0.0.0-other"),
            (self.ps, b"$receipt =", b"$receipt =\xff"),
            (self.sh, b"verify_checksum", b"skip_checksum"),
        ]:
            with self.subTest(path=path, field=before):
                data = path.read_bytes()
                path.write_bytes(data.replace(before, after, 1))
                with self.assertRaises(ValueError):
                    installers.prepare(self.manifest)
                path.write_bytes(data)
                self.assertEqual(self.sh.read_bytes(), original)

    def test_reject_unverified_or_wrong_target_package(self):
        manifest = json.loads(self.manifest.read_bytes())
        name = next(n for n in self.sha if n.endswith(".msi"))
        archive = self.root / name
        archive.write_bytes(b"a different MSI")
        with self.assertRaisesRegex(ValueError, "Archive digest mismatch"):
            installers.prepare(self.manifest)
        manifest["artifacts"][name]["target_triples"] = ["other"]
        self.manifest.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(ValueError, "Invalid installer input"):
            installers.prepare(self.manifest)

    def test_final_bytes_and_single_pass(self):
        installers.prepare(self.manifest)
        with self.assertRaisesRegex(ValueError, "already modified"):
            installers.prepare(self.manifest)
        manifest = json.loads(self.manifest.read_bytes())
        for path in [self.sh, self.ps]:
            original = path.read_text()
            self.assertIn("__install ", original)
            for needle in ["__install ", next(iter(self.sha.values())) if path == self.sh
                           else next(h for n, h in self.sha.items() if n.endswith(".msi"))]:
                path.write_text(original.replace(needle, "missing"))
                with self.assertRaisesRegex(ValueError, "Installer digest mismatch"):
                    installers.verify(self.root, manifest)
                # A regenerated manifest cannot disguise a missing decision or package pin.
                checksums = manifest["artifacts"][path.name]["checksums"]
                checksums["sha256"] = installers.digest(path.read_bytes())
                with self.assertRaisesRegex(ValueError, "Missing or duplicate"):
                    installers.verify(self.root, manifest)
                path.write_text(original)
                checksums["sha256"] = installers.digest(path.read_bytes())
            if path == self.sh or shutil.which("pwsh"):
                with self.assertRaisesRegex(ValueError, "Invalid installer"):
                    installers.check_syntax(path.suffix[1:], path.read_bytes() + b"\n{\n")

    def test_final_manifest_keeps_the_tested_release_and_checksums(self):
        installers.prepare(self.manifest)
        tested = json.loads(self.manifest.read_bytes())
        check_final = run_path(str(Path(__file__).with_name("check-dist.py")))["check_final"]
        # Exercise dist host's manifest merge without creating or uploading a release.
        directory = self.root / "distrib"
        directory.mkdir()
        shutil.copyfile(self.manifest, directory / "global-dist-manifest.json")
        data = subprocess.check_output([
            "dist", "manifest", "--artifacts=all", "--no-local-paths", "--output-format=json",
            "--tag=" + tested["announcement_tag"],
        ], env={**os.environ, "CARGO_TARGET_DIR": str(self.root)})
        check_final(tested, json.loads(data))
        for key in ("app_name", "app_version", "announcement_tag"):
            with self.subTest(field=key):
                final = json.loads(data)
                owner = final if key == "announcement_tag" else final["releases"][0]
                owner[key] = "other"
                with self.assertRaisesRegex(ValueError, "tested release"):
                    check_final(tested, final)
        final = json.loads(data)
        final["releases"][0]["artifacts"].pop()
        with self.assertRaisesRegex(ValueError, "artifact set"):
            check_final(tested, final)
        for name in [*self.sha, "source.tar.gz", self.ps.name, self.sh.name]:
            with self.subTest(artifact=name):
                final = json.loads(data)
                entry = final["artifacts"][name]
                entry["checksums"]["sha256"] = "0" * 64
                with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                    check_final(tested, final)
                del entry["checksums"]
                with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                    check_final(tested, final)
        for key in ("name", "target_triples", "checksum"):
            with self.subTest(field=key):
                final = json.loads(data)
                entry = final["artifacts"]["cageforge-cli-aarch64-pc-windows-msvc.msi"]
                entry[key] = ["other"] if key == "target_triples" else "other"
                with self.assertRaisesRegex(ValueError, "artifact mismatch"):
                    check_final(tested, final)

    @unittest.skipUnless(shutil.which("pwsh"), "Windows package verification requires pwsh")
    def test_verified_download_rejects_modified_zip_and_msi(self):
        installers.prepare(self.manifest)
        # Exercise the generated download code on a local mirror without
        # running a Windows executable. Only replace the final invocation.
        script = self.ps.read_text()
        invocation = "\nInstall-Binary\n}\n"
        self.assertTrue(script.endswith(invocation))
        probe = script.removesuffix(invocation) + r"""
        $stage = [IO.Directory]::CreateDirectory([IO.Path]::Combine($PWD.Path, 'private stage'))
        if ($checksums.Count -ne 4) { throw 'Expected a ZIP and MSI for each Windows build.' }
        foreach ($name in $checksums.Keys) {
            $file = Open-VerifiedFile $stage $name
            try {
                if (!$file.CanRead -or $file.Position -ne 0) { throw "Unreadable $name" }
            } finally { $file.Dispose() }
            [IO.File]::Delete($file.Name)
            [IO.File]::AppendAllText([IO.Path]::Combine($PWD.Path, $name), 'corrupt')
            try {
                $file = Open-VerifiedFile $stage $name
                $file.Dispose()
                throw "Accepted corrupt $name"
            } catch {
                if ($_.Exception.Message -notlike "SHA-256 mismatch for $name.*") { throw }
            }
        }
        }
        """
        env = {**os.environ, "CAGEFORGE_CLI_DOWNLOAD_URL": self.root.as_uri()}
        subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", probe],
                       cwd=self.root, env=env, check=True)

    def test_shell_verifies_before_executing_and_cleans_up(self):
        arch = {"arm64": "aarch64"}.get(platform.machine(), platform.machine())
        os_name = {"Darwin": "apple-darwin", "Linux": "unknown-linux-gnu"}[platform.system()]
        target = f"{arch}-{os_name}"
        name = f"cageforge-cli-{target}.tar.xz"
        candidate = self.root / "cageforge-cli"
        candidate.write_text("""#!/bin/sh
printf '%s\\n' "$@" "$CAGEFORGE_CLI_RECEIPT_TEMPLATE" "$PATH" "$CAGEFORGE_CLI_NO_MODIFY_PATH" > "$HOME/ran"
exit "${CANDIDATE_STATUS:-0}"
""")
        with tarfile.open(self.root / name, "w:xz") as tar:
            tar.add(candidate, arcname=f"package/{candidate.name}")
        manifest = json.loads(self.manifest.read_bytes())
        archive = self.root / name
        manifest["artifacts"][name]["checksums"]["sha256"] = installers.digest(archive.read_bytes())
        self.manifest.write_text(json.dumps(manifest))
        installers.prepare(self.manifest)
        stage = self.root / "temporary files"
        stage.mkdir()
        env = {"HOME": str(self.root), "TMPDIR": str(stage), "PATH": f"{self.root}:/usr/bin:/bin",
               "SHELL": "/bin/sh", "CAGEFORGE_CLI_DOWNLOAD_URL": self.root.as_uri()}
        command = ["sh", "-s", "--", "--no-modify-path"]
        subprocess.run(command, env=env, input=self.sh.read_bytes(), check=True)
        ran = self.root / "ran"
        args = ran.read_text().splitlines()
        self.assertEqual(args[:3], ["__install", self.version, target])
        self.assertEqual(json.loads(args[3])["version"], self.version)
        self.assertEqual(args[4:], [env["PATH"], "1"])
        self.assertEqual(list(stage.iterdir()), [])
        ran.unlink()
        for shell in ("sh", "bash", "zsh"):
            if shutil.which(shell):
                with self.subTest(shell=shell):
                    run = subprocess.run([shell, self.sh], capture_output=True,
                                         env={**env, "CANDIDATE_STATUS": "23"})
                    self.assertEqual(run.returncode, 23, run.stderr)
                    self.assertEqual(list(stage.iterdir()), [])
                    ran.unlink()
        # tar accepts trailing data. Only the pin should reject this modification.
        with archive.open("ab") as handle:
            handle.write(b"extra byte")
        result = subprocess.run(command, env=env, input=self.sh.read_bytes(), capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"SHA-256 mismatch", result.stderr)
        self.assertFalse(ran.exists())
        self.assertEqual(list(stage.iterdir()), [])


if __name__ == "__main__":
    plan = Path(sys.argv.pop(1))
    unittest.main()
