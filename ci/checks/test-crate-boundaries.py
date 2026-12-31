# SPDX-License-Identifier: Apache-2.0
"""Mutate copies of Cargo declarations, never the developer's manifests."""
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import crate_boundaries as checks


class Declarations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = checks.metadata()
        cls.packages = {p["name"]: p for p in cls.data["packages"]}

    def test_checkout(self):
        checks.validate(self.data)

    def edge(self, owner, name, **changes):
        package = self.packages[owner]
        edge = dict(name=name, kind=None, rename=None, target=None, optional=False,
                    features=[], uses_default_features=False, source="registry+https://example.invalid")
        if name in self.packages:
            dep = self.packages[name]
            edge.update(source=None, path=str(Path(dep["manifest_path"]).parent), req="^" + dep["version"])
        edge.update(changes)
        return package, edge

    def test_disallowed_directions_and_disguises(self):
        for owner, dependency, detail in (
            ("cageforge-windows", "cageforge-cli", {}),
            ("cageforge", "cageforge-bindings-core", {}),
            ("cageforge-cli", "cageforge-windows", {"target": 'cfg(target_os = "windows")'}),
            ("cageforge-python", "jni", {"rename": "interface"}),
            ("cageforge-java", "pyo3", {}),
            ("cageforge-bindings-core", "pyo3-stub-gen", {}),
            ("cageforge-path", "clap", {"kind": "dev"}),
            ("cageforge-backend-api", "cageforge-linux", {"optional": True}),
            ("cageforge-backend-api", "cageforge", {"rename": "runtime"}),
            ("cageforge-policy", "cageforge-path", {"kind": "build"}),
            ("cageforge-linux", "cageforge-config", {"target": 'cfg(target_os = "linux")'}),
            ("cageforge-windows", "cageforge-permissions", {"target": 'cfg(target_os = "windows")'}),
            ("cageforge-network-proxy", "cageforge-command", {}),
            ("cageforge-cli", "cageforge-network-proxy", {"kind": "dev", "target": 'cfg(windows)'}),
            ("cageforge", "cageforge-windows", {}),
            ("cageforge-macos", "cageforge-path", {"target": 'cfg(target_os = "linux")'}),
            ("cageforge-cli", "cageforge", {"source": "registry+https://example.invalid", "path": None}),
            ("cageforge-command", "cageforge-path", {"source": "git+https://example.invalid/path"}),
            ("cageforge-command", "cageforge-path", {"path": "/wrong"}),
            ("cageforge-command", "cageforge-path", {"req": "^0.0.1"}),
            ("cageforge-policy", "cageforge-path", {"optional": True}),
            ("cageforge-config", "cageforge-network-proxy", {"optional": True, "features": ["runtime"]}),
            ("cageforge-config", "cageforge-network-proxy", {"optional": True, "uses_default_features": True}),
            ("cageforge-bindings-core", "cageforge", {"features": []}),
        ):
            with self.subTest(owner=owner, dependency=dependency, detail=detail):
                package, edge = self.edge(owner, dependency, **detail)
                with self.assertRaises(ValueError):
                    checks.check_edge(package, edge, self.packages)

    def test_review_tool_and_scoped_dev_exceptions(self):
        for owner, name, target in (
            ("cageforge-cli", "cageforge-network-proxy", 'cfg(target_os = "macos")'),
            ("cageforge-linux", "cageforge-config", 'cfg(target_os = "linux")'),
            ("cageforge-windows", "cageforge-permissions", 'cfg(target_os = "windows")'),
            ("cageforge-network-proxy", "cageforge-command", None),
        ):
            package, edge = self.edge(owner, name, kind="dev", target=target)
            checks.check_edge(package, edge, self.packages)
        package, edge = self.edge("cageforge-upstream-review", "clap")
        checks.check_edge(package, edge, self.packages)

    def test_forwarding_runtime_through_a_renamed_edge(self):
        package, edge = self.edge("cageforge-config", "cageforge-network-proxy", optional=True, rename="gateway")
        with patch.dict(package["features"], {"parser": ["dep:gateway", "gateway/runtime"]}):
            with self.assertRaisesRegex(ValueError, "proxy runtime"):
                checks.check_edge(package, edge, self.packages)

    def test_catalog_cannot_enable_the_parser(self):
        package, edge = self.edge("cageforge", "cageforge-config", optional=True)
        checks.check_edge(package, edge, self.packages)
        for override in ({"uses_default_features": True}, {"features": ["parser"]}):
            with self.assertRaisesRegex(ValueError, "TOML parser"):
                checks.check_edge(package, edge | override, self.packages)
        with patch.dict(package["features"], {"config-templates": ["dep:cageforge-config", "cageforge-config?/parser"]}):
            with self.assertRaisesRegex(ValueError, "TOML parser"):
                checks.check_edge(package, edge, self.packages)

    def test_optional_edges_stay_behind_their_feature(self):
        package, edge = self.edge("cageforge-linux", "cageforge-bwrap",
                                  target='cfg(target_os = "linux")', optional=True)
        checks.check_edge(package, edge, self.packages)
        for bypass in ("dep:cageforge-bwrap", "cageforge-bwrap/embedded"):
            with patch.dict(package["features"], {"extra": [bypass]}):
                with self.assertRaisesRegex(ValueError, "only through the bundled-bubblewrap"):
                    checks.check_edge(package, edge, self.packages)

    def test_changes_entry_point_stops_and_locates_a_bad_edge(self):
        owner, edge = self.edge("cageforge-cli", "cageforge-windows",
                                target='cfg(target_os = "windows")', rename="system")
        with patch.dict(owner, dependencies=[*owner["dependencies"], edge]), \
                patch.object(checks, "metadata", return_value=self.data), patch.object(sys, "argv", ["check"]):
            with self.assertRaises(SystemExit) as result:
                checks.main()
        for part in ("Cargo.toml", "cageforge-cli", "cageforge-windows as system", "normal",
                     'target_os = "windows"', "not allowed"):
            self.assertIn(part, str(result.exception))

    def test_metadata_failure_stops_the_check(self):
        for failure in (subprocess.CalledProcessError(1, "cargo"), FileNotFoundError("cargo")):
            with patch.object(subprocess, "check_output", side_effect=failure), \
                    patch.object(sys, "argv", ["check"]), self.assertRaisesRegex(SystemExit, "cargo"):
                checks.main()

    def test_workspace_member_changes_need_a_review(self):
        for operation in ("add", "remove", "rename"):
            data = deepcopy(self.data)
            pkg = data["packages"][-1]
            if operation == "add":
                data["workspace_members"].append("new")
                data["packages"].append(dict(pkg, name="new", id="new"))
            elif operation == "remove":
                data["workspace_members"].remove(pkg["id"])
            else:
                pkg["name"] = "renamed"
            with self.subTest(operation=operation), self.assertRaisesRegex(ValueError, "stale roles"):
                checks.validate(data)

    def test_publication_and_adapter_roles(self):
        for name, wrong in (("cageforge", []), ("cageforge-python", None),
                            ("cageforge-java", None), ("cageforge-upstream-review", None)):
            with patch.dict(self.packages[name], publish=wrong), self.assertRaisesRegex(ValueError, "publish"):
                checks.validate(self.data)
        adapter = self.packages["cageforge-bindings-core"]
        with patch.dict(adapter, targets=[{"kind": ["cdylib"], "crate_types": ["cdylib"]}]):
            with self.assertRaisesRegex(ValueError, "Rust library"):
                checks.validate(self.data)
        for name in ("cageforge-python", "cageforge-java", "cageforge-bindings-core"):
            with patch.dict(self.packages[name], dependencies=[]), self.assertRaisesRegex(ValueError, "missing"):
                checks.validate(self.data)


class LocalInstructions(unittest.TestCase):
    def test_only_a_complete_local_guide_counts(self):
        guide = "# example\n\n## Ownership\nA\n## Boundaries\nB\n## Verification\nC\n"
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "AGENTS.md"
            parent.write_text(guide)
            path = parent.parent / "example" / "AGENTS.md"
            path.parent.mkdir()
            with self.assertRaisesRegex(ValueError, "own regular"):
                checks.check_guide(path, "example")
            path.symlink_to(parent)
            with self.assertRaisesRegex(ValueError, "own regular"):
                checks.check_guide(path, "example")
            path.unlink()
            for text in ("", "# example-other\n" + guide, guide.replace("## Boundaries", ""),
                         guide.replace("\nA\n", "\n\n"), guide.replace("## Verification", "")):
                path.write_text(text)
                with self.subTest(text=text), self.assertRaisesRegex(ValueError, "AGENTS.md"):
                    checks.check_guide(path, "example")
            path.write_text(guide)
            checks.check_guide(path, "example")


class ActiveCli(unittest.TestCase):
    def test_foreign_missing_and_multiple_backends(self):
        windows = "cageforge-windows v1.0.0\n"
        linux = "cageforge-linux v1.0.0\n"
        for tree in ("", windows, linux + windows):
            with self.subTest(tree=tree), patch.object(subprocess, "check_output", return_value=tree):
                with self.assertRaisesRegex(ValueError, "expected linux"):
                    checks.check_cli("x86_64-unknown-linux-gnu", ["default"])
        config = "cageforge-config v1.0.0|parser\n"
        for variant, packages in (("config", windows), ("none", windows + config),
                                  ("all", windows + config.replace("parser", ""))):
            with patch.object(subprocess, "check_output", return_value=packages):
                with self.assertRaisesRegex(ValueError, "catalog or parser"):
                    checks.check_cli("aarch64-pc-windows-msvc", [variant])
        with patch.object(subprocess, "check_output", return_value=windows + config) as tree:
            checks.check_cli("aarch64-pc-windows-msvc", ["config"])
            args = tree.call_args.args[0]
            for flag in ("--offline", "--locked", "normal,build", "--no-default-features",
                         "aarch64-pc-windows-msvc", "config"):
                self.assertIn(flag, args)


if __name__ == "__main__":
    unittest.main()
