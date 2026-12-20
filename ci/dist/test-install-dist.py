# SPDX-License-Identifier: Apache-2.0
"""Exercise the dist installer without downloading or running an untrusted tool."""
import hashlib
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

dist = runpy.run_path(str(Path(__file__).with_name("install-dist.py")))
install = dist["install"]
host = dist["host"]


class DistInstallation(unittest.TestCase):
    def test_runner_matrix(self):
        tools = {host(system, arch) for system in ("Linux", "macOS", "Windows")
                 for arch in ("X64", "ARM64")}
        self.assertEqual(tools, set(dist["DIGESTS"]))
        self.assertEqual(host("Windows", "ARM64"), "x86_64-pc-windows-msvc")
        with self.assertRaises(SystemExit):
            host("Linux", "ARM")

    def test_connection_reset_fails_the_install_step(self):
        with tempfile.TemporaryDirectory() as directory, patch("subprocess.run") as run:
            run.side_effect = subprocess.CalledProcessError(56, "curl")
            with self.assertRaises(subprocess.CalledProcessError):
                install(host("macOS", "X64"), Path(directory), False)
            command = run.call_args.args[0]
            self.assertTrue(run.call_args.kwargs["check"])
            self.assertIn("--retry-all-errors", command)
            self.assertGreater(int(command[command.index("--retry") + 1]), 0)
            self.assertTrue(command[-1].endswith("cargo-dist-x86_64-apple-darwin.tar.xz"))
            self.assertFalse(list(Path(directory).glob("dist-bin-*")))

    def test_rejects_tampering_and_wrong_version_before_updating_path(self):
        target = host("Windows", "ARM64")
        with tempfile.TemporaryDirectory() as directory, patch("subprocess.check_output") as probe:
            root = Path(directory)
            archives = root / "dist-archive"
            archives.mkdir()
            path = archives / f"cargo-dist-{target}.zip"
            with ZipFile(path, "w") as archive:
                archive.writestr("dist.exe", b"fixture")
            with self.assertRaisesRegex(SystemExit, "SHA-256"):
                install(target, root, True)
            probe.assert_not_called()
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            with patch.dict(dist["DIGESTS"], {target: digest}):
                probe.return_value = "cargo-dist 0.0.1"
                with self.assertRaisesRegex(SystemExit, "Unexpected dist version"):
                    install(target, root, True)
                executable, flag = probe.call_args.args[0]
                self.assertEqual(executable.read_bytes(), b"fixture")
                self.assertEqual(flag, "--version")


if __name__ == "__main__":
    unittest.main()
