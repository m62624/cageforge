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

    def check_links(self, spec, readme="", *args):
        (self.root / "specs/one.md").write_text(spec)
        (self.root / "README.md").write_text(readme)
        subprocess.run(["git", "add", "."], cwd=self.root, check=True)
        return subprocess.run(
            [sys.executable, self.script, *args], cwd=self.root, text=True, capture_output=True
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

    def test_indexes_follow_the_specifications_and_facade_suite(self):
        (self.root / "specs/0042-new.md").touch()
        configs = self.root / "crates/cageforge-config/examples"
        (configs / "runnable").mkdir(parents=True)
        (configs / "runnable/test.toml").touch()
        examples = self.root / "crates/cageforge/examples"
        examples.mkdir(parents=True)
        (examples / "session.rs").touch()
        (self.root / "ci/api").mkdir()
        (self.root / "ci/api/facade.py").write_text('def discover(): return ["session"]')
        result = self.check_links("")
        self.assertIn("missing index entry: 0042-new.md", result.stderr)
        url = "https://github.com/m62624/cageforge/blob/main/crates/cageforge/examples/session.rs"
        self.assertIn(f"missing index entry: {url}", result.stderr)
        config = "https://github.com/m62624/cageforge/blob/main/crates/cageforge-config/examples/runnable/test.toml"
        self.assertIn(f"missing index entry: {config}", result.stderr)
        (configs / "README.md").write_text(f"[Test]({config})")
        (self.root / "specs/README.md").write_text("[New](0042-new.md)")
        (examples / "README.md").write_text(f"[Session]({url})")
        result = self.check_links("")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_published_api_links_match_generated_html(self):
        crate = self.root / "crates/cageforge"
        crate.mkdir(parents=True)
        (crate / "README.md").touch()
        doc = self.root / "target/doc/cageforge"
        doc.mkdir(parents=True)
        (doc / "struct.Session.html").write_text('<section id="method.apply"></section>')
        url = "https://docs.rs/cageforge/latest/cageforge/struct.Session.html#method.apply"
        result = self.check_links("", f"[API]({url})", "--rustdoc", doc.parent)
        self.assertEqual(result.returncode, 0, result.stderr)
        for value, error in [("extend", "missing rustdoc anchor"),
                             ("SessionX", "missing rustdoc item"),
                             ("0.15.0", "use the latest rustdoc page")]:
            broken = url.replace({"extend": "apply", "SessionX": "Session"}.get(value, "latest"), value)
            result = self.check_links("", f"[API]({broken})", "--rustdoc", doc.parent)
            self.assertIn(error, result.stderr)

    def test_missing_file_and_headings(self):
        result = self.check_links("[Missing](three.md)\n[Here](#missing)\n[Code](two.md#example)")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("specs/one.md:1: missing target: three.md", result.stderr)
        self.assertIn("specs/one.md:2: missing heading: #missing", result.stderr)
        self.assertIn("specs/one.md:3: missing heading: two.md#example", result.stderr)


if __name__ == "__main__":
    unittest.main()
