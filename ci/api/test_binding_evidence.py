#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Negative controls for the final binding matrix, separate from native execution."""

import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import binding_evidence as gate

REVISION = "a" * 40
BINARY = "b" * 64


def selection(systems, *, psec=False):
    jobs = ["python-binding", "java-binding"]
    if "linux" in systems:
        jobs.extend(["python-linux-qemu", "java-linux-qemu"])
    if psec:
        jobs.append("windows-psec-integration")
    return {
        "python_binding": "true",
        "java_binding": "true",
        "python_matrix": json.dumps(
            {"include": gate.matrices.python_bindings(systems)}
        ),
        "java_matrix": json.dumps({"include": gate.matrices.bindings(systems)}),
        "required": json.dumps(jobs),
    }


def fixtures(root, system, *, psec=False, revision=REVISION):
    label, runner = gate.matrices.HOSTS[system]
    triple, backend = gate.matrices.BINDING_MACHINES[runner]
    target = gate.resource_name(triple)
    if psec:
        target, backend = "windows-aarch64", "mxc"
    base = {
        "os": system,
        "architecture": target.split("-")[1],
        "target": target,
        "revision": revision,
        "status": "passed",
    }
    files = {}

    def write(folder, row):
        if psec:
            folder = "windows-psec"
        stem = row["id"]
        if "variant" in row:
            stem += "-" + row["variant"]
        name = f"{row['id']}-{target}" + stem.removeprefix(row["id"]) + ".json"
        location = root / f"api-evidence-{folder}" / name
        location.parent.mkdir(parents=True, exist_ok=True)
        location.write_text(json.dumps(row), encoding="utf-8")
        files[stem] = location

    platform = {
        "macos": "macosx_11_0_arm64",
        "windows": "win_arm64" if psec else "win_amd64",
        "linux": "linux_x86_64",
    }[system]
    for row in gate.matrices.python_bindings({system}):
        version = row["python"].replace(".", "")
        variant = row["variant"]
        abi = "abi3" if variant == "abi3" else "cp" + version
        wheel = f"cageforge-{gate.VERSION}-cp{version.rstrip('t')}-{abi}-{platform}.whl"
        digest = hashlib.sha256(wheel.encode()).hexdigest()
        profile = gate.ROOT / "crates/cageforge-config/examples/network-gateway.toml"
        package = {
            **base,
            "id": "python-package",
            "language": "python",
            "backend": None,
            "variant": variant,
            "package": wheel,
            "sha256": digest,
            "documents": {
                item.name: hashlib.sha256(item.read_bytes()).hexdigest()
                for item in (profile, profile.with_name("linux-desktop.toml"))
            },
            "operations": [
                "python-installed-imports",
                "python-typed-review",
                "python-gateway-timeout",
                "python-linux-gui",
                "python-negative-controls",
            ],
        }
        job = f"python-{label}-{variant}"
        write(job, package)
        if system != "linux" or variant == "abi3":
            native = gate.PYTHON["report"](
                gate.PYTHON["discover"](),
                target,
                backend,
                variant,
                wheel,
                digest,
                BINARY,
                revision,
            )
            write("python-linux-qemu" if system == "linux" else job, native)

    jar, digest = f"cageforge-java-{gate.VERSION}.jar", "c" * 64
    _, exports = gate.jvm_api.declarations(
        gate.jvm_api.CONTRACT.read_text().splitlines()
    )
    write(
        f"jvm-{label}",
        {
            **base,
            "id": "jvm-abi",
            "language": "jvm",
            "package": jar,
            "sha256": digest,
            "contract_sha256": hashlib.sha256(
                gate.jvm_api.CONTRACT.read_bytes()
            ).hexdigest(),
            "exports": sorted(exports),
        },
    )
    for language in ("java", "kotlin"):
        report = gate.JVM["expected_report"](
            gate.JVM["discover"](),
            language,
            target,
            backend,
            jar,
            digest,
            BINARY,
            revision,
        )
        write(
            "java-linux-qemu" if system == "linux" else f"jvm-{label}",
            {
                **base,
                **report,
                "id": f"{language}-native",
            },
        )
    return files


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.outputs = selection({"linux"})
        self.paths = fixtures(self.root, "linux")

    def validate(self):
        return gate.verify(self.root, REVISION, self.outputs)

    def test_all_selected_hosts_and_both_python_abis(self):
        paths = set(self.paths.values())
        for host in ("macos", "windows"):
            paths.update(fixtures(self.root, host).values())
        self.outputs = selection({"linux", "macos", "windows"})
        (self.root / "config.json").write_text('{"id":"config"}')
        self.assertEqual(self.validate(), {p.name for p in paths})
        for path in paths:
            if path.name.startswith("python-native-"):
                report = json.loads(path.read_bytes())
                examples = {row["operation"] for row in report["examples"]}
                self.assertIn("stream", examples)
                self.assertEqual("windows-setup" in examples, report["os"] == "windows")
                self.assertEqual("windows-maintenance" in examples, report["os"] == "windows")
            elif path.name.startswith(("java-native-", "kotlin-native-")):
                report = json.loads(path.read_bytes())
                examples = {row["operation"] for row in report["examples"]}
                self.assertEqual("maintenance" in examples, report["os"] == "windows")

    def test_missing_stale_skipped_or_changed(self):
        for name, path, replacement in (
            ("python-package-abi3", "revision", "e" * 40),
            (
                "python-package-free_threaded",
                "package",
                "cageforge-invalid-abi3-linux_x86_64.whl",
            ),
            ("python-package-free_threaded", "operations", []),
            ("python-native-abi3", "sha256", "e" * 64),
            ("python-native-abi3", "runtime.0.operations", []),
            ("python-native-abi3", "examples.0.status", "skipped"),
            ("python-native-abi3", "backend", "acl"),
            ("python-native-abi3", "documents", {}),
            ("jvm-abi", "contract_sha256", "e" * 64),
            ("jvm-abi", "exports", []),
            ("java-native", "package", "unrelated.jar"),
            ("java-native", "target", "linux-aarch64"),
            ("java-native", "fixture_sha256", "e" * 64),
            ("java-native", "runtime.0.process_sha256", "invalid"),
            ("kotlin-native", "status", "skipped"),
            ("kotlin-native", "runtime.0.process_sha256", "e" * 64),
            ("kotlin-native", "runtime.0.consumer_sha256", "e" * 64),
            ("kotlin-native", "examples.0.sha256", "e" * 64),
            ("kotlin-native", "language", "java"),
        ):
            with self.subTest(name=name, field=path):
                file = self.paths[name]
                original = file.read_bytes()
                row = current = json.loads(original)
                *keys, field = path.split(".")
                for key in keys:
                    current = current[int(key)] if key.isdigit() else current[key]
                current[field] = replacement
                file.write_text(json.dumps(row))
                try:
                    with self.assertRaisesRegex(ValueError, field):
                        self.validate()
                finally:
                    file.write_bytes(original)

    def test_duplicate_empty_or_missing(self):
        file = self.paths["python-native-abi3"]
        duplicate = self.root / file.name
        shutil.copy(file, duplicate)
        with self.assertRaisesRegex(ValueError, "duplicate report"):
            self.validate()
        duplicate.unlink()
        for value in ("{}", "", '{"id": "python-native", "id": "python-native"}'):
            file.write_text(value)
            with self.assertRaises(ValueError):
                self.validate()
        file.unlink()
        with self.assertRaisesRegex(ValueError, "missing python-native"):
            self.validate()

    def test_wrong_job_cannot_replace_the_vm(self):
        file = self.paths["java-native"]
        file.rename(self.paths["jvm-abi"].parent / file.name)
        with self.assertRaisesRegex(
            ValueError, "expected api-evidence-java-linux-qemu"
        ):
            self.validate()

    def test_incomplete_matrix_or_unselected_job(self):
        rows = json.loads(self.outputs["python_matrix"])["include"]
        for changed in ([rows[0]], [rows[0], rows[0]]):
            self.outputs["python_matrix"] = json.dumps({"include": changed})
            with self.assertRaisesRegex(ValueError, "python.*matrix"):
                self.validate()
        self.outputs = selection({"linux"})
        self.outputs["required"] = json.dumps(["java-binding", "python-binding"])
        with self.assertRaisesRegex(ValueError, "python-linux-qemu"):
            self.validate()
        self.outputs = {}
        with self.assertRaisesRegex(ValueError, "unselected"):
            self.validate()

    def test_acl_reports_cannot_replace_mxc(self):
        fixtures(self.root, "windows")
        self.outputs = selection({"linux", "windows"})
        self.validate()
        _, runner = gate.matrices.HOSTS["windows"]
        machines = gate.matrices.BINDING_MACHINES
        with patch.dict(machines, {runner: (machines[runner][0], "mxc")}):
            with self.assertRaisesRegex(ValueError, "matrix"):
                self.validate()
            self.outputs = selection({"linux", "windows"})
            with self.assertRaisesRegex(ValueError, "backend.*mxc.*acl"):
                self.validate()
            files = fixtures(self.root, "windows")
            self.validate()
            file = files["kotlin-native"]
            row = json.loads(file.read_bytes())
            row["runtime"][1]["backend"] = "acl"
            file.write_text(json.dumps(row))
            with self.assertRaisesRegex(ValueError, "kotlin.*backend.*mxc.*acl"):
                self.validate()

    def test_psec_reports_are_required_in_addition_to_server_reports(self):
        fixtures(self.root, "windows")
        self.outputs = selection({"linux", "windows"}, psec=True)
        with self.assertRaisesRegex(
            ValueError, "missing python-package-windows-aarch64"
        ):
            self.validate()
        arm = fixtures(self.root, "windows", psec=True)
        self.assertEqual(len(arm), 7)
        self.validate()
        for file in arm.values():
            with self.subTest(missing=file.name):
                contents = file.read_bytes()
                file.unlink()
                with self.assertRaisesRegex(ValueError, "missing " + file.name):
                    self.validate()
                file.write_bytes(contents)
        self.outputs = selection({"linux", "windows"})
        with self.assertRaisesRegex(ValueError, "unselected.*windows-aarch64"):
            self.validate()

    def test_arm_consumers_require_native_wheels_and_both_engines(self):
        self.outputs = selection({"linux"}, psec=True)
        arm = fixtures(self.root, "windows", psec=True)
        self.validate()
        for name in (
            "python-native-abi3",
            "python-native-free_threaded",
            "java-native",
            "kotlin-native",
        ):
            file = arm[name]
            original = file.read_bytes()
            row = json.loads(original)
            acl, mxc = row["runtime"]
            for engines in ([acl], [mxc], [acl, acl], [mxc, mxc]):
                with self.subTest(name=name, engines=[e["backend"] for e in engines]):
                    file.write_text(json.dumps({**row, "runtime": engines}))
                    with self.assertRaisesRegex(ValueError, "runtime"):
                        self.validate()
            file.write_bytes(original)
        for variant, bad in (
            ("abi3", "cp311-abi3-win_arm64"),
            ("abi3", "cp310-abi3-win_amd64"),
            ("free_threaded", "cp314-cp314-win_arm64"),
        ):
            with self.subTest(variant=variant, wheel=bad):
                file = arm[f"python-package-{variant}"]
                original = file.read_bytes()
                row = json.loads(original)
                row["package"] = f"cageforge-{gate.VERSION}-{bad}.whl"
                file.write_text(json.dumps(row))
                with self.assertRaisesRegex(ValueError, "windows-aarch64 package"):
                    self.validate()
                file.write_bytes(original)

    def test_arm_artifact_owner_and_server_architecture_are_checked(self):
        self.outputs = selection({"linux", "windows"}, psec=True)
        server = fixtures(self.root, "windows")
        arm = fixtures(self.root, "windows", psec=True)
        for name in ("python-package-abi3", "jvm-abi", "kotlin-native"):
            with self.subTest(name=name):
                file = arm[name]
                misplaced = file.rename(server[name].parent / file.name)
                with self.assertRaisesRegex(
                    ValueError, "expected api-evidence-windows-psec"
                ):
                    self.validate()
                misplaced.rename(file)
                original = file.read_bytes()
                shutil.copyfile(server[name], file)
                with self.assertRaisesRegex(ValueError, "windows-aarch64"):
                    self.validate()
                file.write_bytes(original)


if __name__ == "__main__":
    unittest.main()
