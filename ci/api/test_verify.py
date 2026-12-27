#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the selected job, trusted source and artifact ownership boundaries."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import verify
from test_binding_evidence import fixtures

CHECKOUT = "f" * 40
HEAD = "a" * 40


def selection(**kwargs):
    plan = verify.gate.changes.Plan(**kwargs)
    return {
        key: value if isinstance(value, str) else json.dumps(value)
        for key, value in plan.outputs().items()
    }


class GateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "reports"
        self.trusted = Path(temp.name) / "native-linux-vm.yml"
        self.linux = selection(native={"linux"})

    def write(self, job, filename, report):
        path = self.root / f"api-evidence-{job}" / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def run_linux(self, **kwargs):
        return verify.verify(
            self.root, CHECKOUT, self.linux, trusted_workflow=self.trusted, **kwargs
        )

    def test_non_native_route_does_not_require_a_guest(self):
        with patch.object(verify, "linux_revision", side_effect=AssertionError):
            for plan in (
                selection(),
                selection(cli_only=True),
                selection(common={"windows"}),
            ):
                self.assertEqual(
                    verify.verify(self.root, CHECKOUT, plan, linux_head=HEAD), set()
                )

    def test_matrix_integrity_precedes_the_reports(self):
        invalid = {**self.linux, "matrix_digest": "0" * 64}
        with self.assertRaisesRegex(ValueError, "matrix"):
            verify.verify(self.root, CHECKOUT, invalid)

    def test_contract_requires_each_selected_source(self):
        with self.assertRaisesRegex(ValueError, "config-fields.json"):
            verify.verify(self.root, CHECKOUT, selection(common={"linux"}))
        with self.assertRaisesRegex(ValueError, "rust-consumers"):
            self.run_linux(linux_report=CHECKOUT)
        with self.assertRaisesRegex(ValueError, "rust-consumers"):
            verify.verify(self.root, CHECKOUT, selection(native={"macos"}))
        with self.assertRaisesRegex(
            ValueError, "missing python-package-windows-aarch64"
        ):
            verify.verify(self.root, CHECKOUT, selection(native={"windows"}))
        fixtures(self.root, "windows", psec=True, revision=CHECKOUT)
        with self.assertRaisesRegex(ValueError, "preinstall"):
            verify.verify(self.root, CHECKOUT, selection(native={"windows"}))
        with self.assertRaisesRegex(ValueError, "python-package"):
            verify.verify(
                self.root, CHECKOUT, selection(common={"linux"}, python={"linux"})
            )

    def test_only_the_known_pre_report_trusted_launcher_can_lack_an_output(self):
        with self.assertRaisesRegex(ValueError, "trusted launcher identity"):
            self.run_linux(linux_head=HEAD)
        self.trusted.write_bytes(b"unrecognized launcher")
        with self.assertRaisesRegex(ValueError, "Missing Linux VM evidence"):
            self.run_linux(linux_head=HEAD)
        previous = b"prior workflow"
        self.trusted.write_bytes(previous)
        with patch.object(
            verify, "LEGACY_WORKFLOW_SHA256", hashlib.sha256(previous).hexdigest()
        ):
            with patch("builtins.print") as log:
                self.assertEqual(self.run_linux(linux_head=HEAD), set())
                self.assertIn("unavailable", str(log.call_args))
            with self.assertRaisesRegex(ValueError, "Linux VM tested"):
                self.run_linux(linux_head=HEAD, linux_report=CHECKOUT)
            self.write("linux", "rust-facade.json", {"os": "linux"})
            with self.assertRaisesRegex(ValueError, "no matching trusted VM output"):
                self.run_linux(linux_head=HEAD)

    def test_pr_guest_compares_head_but_other_artifacts_use_the_checkout(self):
        files = {
            "linux": {"rust-facade.json": {"os": "linux"}},
            "macos": {"rust-facade.json": {"os": "darwin"}},
        }
        for job, records in files.items():
            for name, row in records.items():
                self.write(job, name, row)
        self.write("config", "config-fields.json", {"id": "fields"})
        native = Mock(side_effect=lambda root, os, sha: files[os])
        fields = Mock()
        plan = selection(native={"linux", "macos"}, common={"linux"})
        with patch.dict(verify.CHECKS, verify_native=native, verify_fields=fields):
            verify.verify(self.root, CHECKOUT, plan, linux_head=HEAD, linux_report=HEAD)
            native.assert_any_call(self.root, "linux", HEAD)
            native.assert_any_call(self.root, "macos", CHECKOUT)
            fields.assert_called_once_with(self.root, CHECKOUT)
            for name, other in (("linux", "macos"), ("macos", "linux")):
                self.write(name, "rust-facade.json", files[other]["rust-facade.json"])
            with self.assertRaisesRegex(ValueError, "misplaced"):
                verify.verify(
                    self.root, CHECKOUT, plan, linux_head=HEAD, linux_report=HEAD
                )

    def test_release_ref_requires_the_explicit_checkout(self):
        with self.assertRaisesRegex(ValueError, "Linux VM tested"):
            self.run_linux(linux_report=HEAD)
        report = {"rust-facade.json": {"os": "linux"}}
        self.write("linux", "rust-facade.json", report["rust-facade.json"])
        native = Mock(return_value=report)
        with patch.dict(verify.CHECKS, verify_native=native):
            self.run_linux(linux_report=CHECKOUT)
            native.assert_called_once_with(self.root, "linux", CHECKOUT)

    def test_windows_server_cannot_supply_mxc_evidence(self):
        reports = {
            "cli-windows-x86_64-offline.json": {"suite": "offline"},
            "cli-windows-aarch64-network.json": {"suite": "network"},
            "rust-facade.json": {"os": "windows"},
        }
        for name, row in reports.items():
            self.write(
                "windows-server" if "offline" in name else "windows-psec", name, row
            )
        arm = fixtures(self.root, "windows", psec=True, revision=CHECKOUT)
        plan = selection(native={"windows"})
        with patch.dict(verify.CHECKS, verify_native=Mock(return_value=reports)):
            selected = verify.verify(self.root, CHECKOUT, plan)
            self.assertTrue(
                {p.relative_to(self.root) for p in arm.values()} <= selected
            )
            name = "cli-windows-aarch64-network.json"
            target = self.write("windows-server", name, reports[name])
            with self.assertRaisesRegex(ValueError, "unexpected"):
                verify.verify(self.root, CHECKOUT, plan)
            (self.root / "api-evidence-windows-psec" / target.name).unlink()
            with self.assertRaisesRegex(ValueError, "misplaced"):
                verify.verify(self.root, CHECKOUT, plan)

    def test_python_only_does_not_require_psec_or_jvm(self):
        reports = fixtures(self.root, "windows", revision=CHECKOUT)
        for name, path in reports.items():
            if not name.startswith("python-"):
                path.unlink()
        plan = selection(common={"windows"}, python={"windows"})
        self.assertEqual(len(verify.verify(self.root, CHECKOUT, plan)), 4)


if __name__ == "__main__":
    unittest.main()
