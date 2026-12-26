# SPDX-License-Identifier: Apache-2.0
"""Exercise the Markdown link check in a small, uncommitted checkout."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class LinkChecks(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.script = self.root / "ci/checks/check-links.py"
        self.script.parent.mkdir(parents=True)
        shutil.copyfile(Path(__file__).with_name("check-links.py"), self.script)
        (self.root / "specs").mkdir()
        (self.root / "specs/two.md").write_text("## Public API\n```sh\n# Example\n```\n")
        (self.root / "specs/example.toml").touch()
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)

    def check_links(self, spec, readme=""):
        (self.root / "specs/one.md").write_text(spec)
        (self.root / "README.md").write_text(readme)
        subprocess.run(["git", "add", "."], cwd=self.root, check=True)
        return subprocess.run(
            [sys.executable, self.script], cwd=self.root, text=True, capture_output=True
        )

    def test_spec_links_and_published_readme(self):
        result = self.check_links(
            "# Setup\n[Here](#setup) [Next](two.md)\n[API]: two.md#public-api\n",
            "[API](https://github.com/m62624/cageforge/blob/main/specs/two.md#public-api)",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_relative_links_stay_in_specifications(self):
        result = self.check_links(
            "[Outside](../README.md)\n[Encoded](%2E%2E/README.md)\n"
            "[Config](example.toml)\n[Remote](//example.com/two.md)\n",
            "[Local](specs/two.md)\n# Title\n[Here](#title)",
        )
        self.assertNotEqual(result.returncode, 0)
        for number in (1, 2, 3):
            self.assertIn(f"specs/one.md:{number}: relative links must point", result.stderr)
        self.assertIn("specs/one.md:4: use an absolute URL", result.stderr)
        self.assertIn("README.md:1: use an absolute URL", result.stderr)
        self.assertIn("README.md:3: use an absolute URL", result.stderr)

    def test_missing_file_and_headings(self):
        result = self.check_links("[Missing](three.md)\n[Here](#missing)\n[Code](two.md#example)")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("specs/one.md:1: missing target: three.md", result.stderr)
        self.assertIn("specs/one.md:2: missing heading: #missing", result.stderr)
        self.assertIn("specs/one.md:3: missing heading: two.md#example", result.stderr)


if __name__ == "__main__":
    unittest.main()
