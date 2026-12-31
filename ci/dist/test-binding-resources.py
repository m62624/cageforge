# SPDX-License-Identifier: Apache-2.0
"""Check JVM and Python package resources without a native build."""
import hashlib
import json
from pathlib import Path
from runpy import run_path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import native
import stage_binding
from targets import (ARCHES, JVM_LIBRARIES, PYTHON_VERSIONS, TARGETS, archive_name,
                     python_build_versions, resource_name)

audit = run_path(str(Path(__file__).with_name("check-binding-resources.py")))
regular = "cp" + PYTHON_VERSIONS["abi3"].replace(".", "") + "-abi3"
free_abi = PYTHON_VERSIONS["free_threaded"].replace(".", "")
free = f"cp{free_abi[:-1]}-cp{free_abi}"


def write_package(path, files):
    with ZipFile(path, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)


class CargoPackages(unittest.TestCase):
    def test_config_package_must_match_every_template(self):
        with TemporaryDirectory() as folder, patch.object(native, "ROOT", Path(folder)):
            check = run_path(str(Path(__file__).with_name("check-helper-packages.py")))["check_config_templates"]
            root = Path(folder)
            templates = root / "crates/cageforge-config/templates"
            templates.mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "No TOML examples"):
                check("1.0", root)
            with tarfile.open(root / "cageforge-cli-1.0.crate", "w"):
                pass
            source = templates / "first.toml"
            source.write_bytes(b"first")
            with tarfile.open(root / "cageforge-config-1.0.crate", "w") as archive:
                archive.add(source, "cageforge-config-1.0/templates/first.toml")
            check("1.0", root)
            extra = templates / "second.toml"
            extra.write_bytes(b"second")
            with self.assertRaisesRegex(ValueError, "Wrong template inventory"):
                check("1.0", root)
            extra.unlink()
            source.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "Changed template"):
                check("1.0", root)

    def test_private_binding_dependencies_stay_out_of_the_registry(self):
        packages = run_path(str(Path(__file__).with_name("check-helper-packages.py")))
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "Cargo.toml").write_text('[workspace]\nresolver="3"\nmembers=["crates/*"]\n')
            for name, dep in [("facade", None), ("cli", "facade"),
                              ("bridge", "facade"), ("binding", "bridge")]:
                crate = root / "crates" / name
                (crate / "src").mkdir(parents=True)
                (crate / "src/lib.rs").touch()
                manifest = f'[package]\nname="{name}"\nversion="0.1.0"\nedition="2024"\n'
                if name in ("bridge", "binding"):
                    manifest += 'publish=false\n'
                if dep:
                    manifest += f'[dependencies]\n{dep}={{path="../{dep}",version="0.1.0"}}\n'
                (crate / "Cargo.toml").write_text(manifest)
            subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=root, check=True)
            with patch.object(native, "ROOT", root):
                command = packages["package_command"](native.workspace())
            subprocess.run([*command, "--offline", "--quiet", "--target-dir", "target"],
                           cwd=root, check=True)
            output = root / "target/package"
            for directory in (output, output / "tmp-registry"):
                self.assertEqual({p.name for p in directory.glob("*.crate")},
                                 {"facade-0.1.0.crate", "cli-0.1.0.crate"}, directory)


class JvmReports(unittest.TestCase):
    def test_loader_reports_match_the_portable_rust_diagnostics(self):
        # The JVM loader needs a report before it can load JNI. Reuse the
        # Rust snapshots for native helpers and substitute only the basename
        # when checking the JVM library on each platform.
        reports = native.ROOT / ("crates/bindings/cageforge-java/jvm/src/main/resources/"
                                 "META-INF/cageforge/native-resource-reports.properties")
        actual = {}
        for line in reports.read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                name, data = line.split("=", 1)
                self.assertNotIn(name, actual)
                actual[name] = json.loads(data)
        snapshots = native.ROOT / "crates/cageforge-cli/tests/snapshots"
        expected = {}
        for path in snapshots.glob("diagnostic_reports__native_resource_*.snap"):
            report = json.loads(path.read_text(encoding="utf-8").split("\nJSON:\n")[1])
            resource = report["resource"]
            expected[resource["value"]] = report
            library = JVM_LIBRARIES[report["platform"]]
            expected[library] = {**report, "resource": {**resource, "value": library}}
        self.assertEqual(actual, expected)


class BubblewrapResources(unittest.TestCase):
    def test_helper_archive_and_bindings_preserve_the_exact_digest(self):
        for arch in ARCHES:
            target = f"{arch}-unknown-linux-gnu"
            source = native.bubblewrap_assets(target)
            with self.subTest(target=target), TemporaryDirectory() as folder:
                root = Path(folder)
                with patch.object(native, "ROOT", root), patch.object(stage_binding, "ROOT", root):
                    self.check_target(root, target, source)

    def check_target(self, root, target, source):
        helpers = root / "helpers"
        helpers.mkdir()
        binary = (source / "bwrap").read_bytes()
        expected = hashlib.sha256(binary).hexdigest().encode("ascii")
        self.assertEqual((source / "bwrap.sha256").read_bytes(), expected)
        # Only the ELF header is inspected for the fixture helper and JNI library.
        (helpers / "cageforge-linux-helper").write_bytes(binary[:20] + b"helper")
        (helpers / "bwrap").write_bytes(binary)
        checksum = helpers / "bwrap.sha256"
        checksum.write_bytes(expected)
        files = native.payload(target, helpers)
        archive = helpers / archive_name(target)
        native.write_archive(archive, files)
        pins = native.manifest(target, "1.0", files, archive)
        (helpers / "manifest.json").write_text(json.dumps(pins))
        (helpers / "commit").write_text("test")
        assets = native.bubblewrap_assets(target)
        assets.mkdir(parents=True)
        # The CLI and both bindings may share this bundle across CI jobs.
        # Reject a wrong or damaged download before staging any resources.
        for path, bad, error in (
            (helpers / "commit", b"other", "commit"),
            (helpers / "manifest.json", json.dumps(pins | {"version": "0.9"}).encode(), "manifest"),
            (helpers / "manifest.json", json.dumps(pins | {"target": "other"}).encode(), "manifest"),
            (helpers / "cageforge-linux-helper", binary[:20] + b"changed", "manifest"),
            (archive, archive.read_bytes() + b"\n", "manifest"),
        ):
            with self.subTest(resource=path.name, error=error):
                original = path.read_bytes()
                path.write_bytes(bad)
                try:
                    with self.assertRaisesRegex(SystemExit, error):
                        native.stage(target, helpers, "1.0", "test")
                finally:
                    path.write_bytes(original)
                self.assertFalse((assets / "bwrap").exists())
                self.assertFalse((root / "crates/cageforge-linux/native-assets" / target).exists())
        native.stage(target, helpers, "1.0", "test")
        self.assertEqual((assets / checksum.name).read_bytes(), expected)

        build = root / "target" / target / "release"
        build.mkdir(parents=True)
        (build / JVM_LIBRARIES["linux"]).write_bytes(binary[:20] + b"jni")
        licenses = root / "crates/cageforge-bwrap/licenses"
        licenses.mkdir()
        (licenses / "bubblewrap-COPYING").touch()
        bindings = root / "crates/bindings"
        stage_binding.package(target, "python", helpers, build)
        wheel_dir = bindings / "cageforge-python/python/cageforge/native" / resource_name(target)
        self.assertEqual((wheel_dir / checksum.name).read_bytes(), expected)
        stage_binding.package(target, "java", helpers, build)
        jar_dir = bindings / "cageforge-java/jvm/build/native"
        members = {p.relative_to(jar_dir).as_posix(): p.read_bytes()
                   for p in jar_dir.rglob("*") if p.is_file()}
        entry = f"META-INF/native/{resource_name(target)}/{checksum.name}"
        self.assertEqual(members[entry], expected)
        jar = root / "test.jar"
        write_package(jar, members)
        audit["check"](jar, helpers, target)

        for bad in (expected[:-1], expected + b"0", expected + b"\n", expected + b"\r\n",
                    expected + b" ", b"A" + expected[1:], b"g" + expected[1:],
                    b"\xef\xbb\xbf" + expected, b"0" * 64):
            with self.subTest(bad=bad):
                checksum.write_bytes(bad)
                with self.assertRaisesRegex(SystemExit, "bwrap.sha256"):
                    native.payload(target, helpers)
                checksum.write_bytes(expected)
                (assets / checksum.name).write_bytes(bad)
                for language in ("python", "java"):
                    with self.assertRaisesRegex(SystemExit, "bwrap.sha256"):
                        stage_binding.package(target, language, helpers, build)
                write_package(jar, members | {entry: bad})
                with self.assertRaisesRegex(SystemExit, "changed .*bwrap.sha256"):
                    audit["check"](jar, helpers, target)


class WheelLayout(unittest.TestCase):
    def test_only_windows_arm_needs_a_newer_build_interpreter(self):
        for target in TARGETS:
            versions = python_build_versions(target)
            self.assertEqual(versions["free_threaded"], PYTHON_VERSIONS["free_threaded"])
            if target == "aarch64-pc-windows-msvc":
                self.assertEqual(versions["abi3"], "3.11")
            else:
                self.assertEqual(versions["abi3"], PYTHON_VERSIONS["abi3"])

    def test_release_needs_one_wheel_per_abi(self):
        first = Path(f"cageforge-1.0-{regular}-platform.whl")
        second = Path(f"cageforge-1.0-{free}-platform.whl")
        wrong = Path(f"cageforge-1.0-cp39-{free.split('-')[1]}-platform.whl")
        check = audit["check_wheel_pair"]
        check([second, first])
        for paths in ([first], [second], [first, first], [first, wrong], [first, second, first]):
            with self.assertRaises(SystemExit, msg=paths):
                check(paths)

    def test_release_needs_licenses_and_types_in_each_wheel(self):
        path = Path(f"cageforge-1.0-{regular}-platform.whl")
        info = "cageforge-1.0.dist-info"
        members = {"LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", "cageforge/py.typed",
                   "cageforge/__init__.py", "cageforge/_cageforge.pyi", f"{info}/METADATA",
                   f"{info}/licenses/LICENSE", f"{info}/licenses/NOTICE"}
        check = audit["check_wheel_metadata"]
        check(path, members)
        for name in members:
            with self.assertRaises(SystemExit, msg=name):
                check(path, members - {name})
        with self.assertRaises(SystemExit):
            check(path, members | {"other.dist-info/METADATA"})

    def test_windows_wheels_match_checkout_sources(self):
        package = native.ROOT / "crates/bindings/cageforge-python/python"
        sources = {
            name: (package / name).read_bytes()
            for name in ("cageforge/__init__.py", "cageforge/_cageforge.pyi", "cageforge/py.typed")
        }
        info = "cageforge-1.0.dist-info"
        licenses = ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md", f"{info}/METADATA",
                    f"{info}/licenses/LICENSE", f"{info}/licenses/NOTICE")
        for arch, platform, machine in (("x86_64", "win_amd64", b"d\x86"),
                                        ("aarch64", "win_arm64", b"d\xaa")):
            target = f"{arch}-pc-windows-msvc"
            # Only PE header bytes are inspected. No Windows binary runs here.
            header = b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\0\0" + machine
            with TemporaryDirectory() as folder:
                root = Path(folder)
                files = dict.fromkeys(licenses, b"")
                for name in TARGETS[target][1]:
                    data = header + name.encode()
                    (root / name).write_bytes(data)
                    files[f"cageforge/native/{resource_name(target)}/{name}"] = data
                for tags, suffix in ((regular, "pyd"), (free, f"cp{free_abi}-{platform}.pyd")):
                    wheel = root / f"cageforge-1.0-{tags}-{platform}.whl"
                    contents = files | sources | {f"cageforge/_cageforge.{suffix}": header}
                    write_package(wheel, contents)
                    audit["check"](wheel, root, target)
                    with patch.object(native, "ROOT", root):
                        with self.assertRaisesRegex(SystemExit, "missing checkout source"):
                            audit["check"](wheel, root, target)
                    for name, data in sources.items():
                        with self.subTest(wheel=wheel.name, member=name):
                            write_package(wheel, {k: v for k, v in contents.items() if k != name})
                            with self.assertRaisesRegex(SystemExit, "missing wheel members"):
                                audit["check"](wheel, root, target)
                            write_package(wheel, contents | {name: data + b"# stale\r\n"})
                            with self.assertRaisesRegex(SystemExit, "changed " + name):
                                audit["check"](wheel, root, target)

    def test_windows_platform_in_wheel_and_module_must_match_target(self):
        check = audit["wheel_extension"]
        for arch, expected, other in (("x86_64", "win_amd64", "win_arm64"),
                                      ("aarch64", "win_arm64", "win_amd64")):
            target = f"{arch}-pc-windows-msvc"
            for tags, suffix in ((regular, "pyd"), (free, f"cp{free_abi}-{expected}.pyd")):
                wheel = Path(f"cageforge-1.0-{tags}-{other}.whl")
                with self.assertRaisesRegex(SystemExit, "expected platform " + expected):
                    check(wheel, [f"cageforge/_cageforge.{suffix}"], target)
            wheel = Path(f"cageforge-1.0-{free}-{expected}.whl")
            with self.assertRaisesRegex(SystemExit, "wrong extension"):
                check(wheel, [f"cageforge/_cageforge.cp{free_abi}-{other}.pyd"], target)

    def test_only_the_importable_extension_is_shipped(self):
        wheel_extension = audit["wheel_extension"]
        for target, platform, module_a, module_b, duplicate in (
            ("x86_64-unknown-linux-gnu", "linux_x86_64", "abi3.so",
             f"cpython-{free_abi}-x86_64-linux-gnu.so", "lib_cageforge.so"),
            ("aarch64-unknown-linux-gnu", "manylinux_2_17_aarch64.manylinux2014_aarch64", "abi3.so",
             f"cpython-{free_abi}-aarch64-linux-gnu.so", "lib_cageforge.so"),
            ("x86_64-apple-darwin", "macosx_10_12_x86_64", "abi3.so",
             f"cpython-{free_abi}-darwin.so", "lib_cageforge.dylib"),
            ("aarch64-apple-darwin", "macosx_11_0_arm64", "abi3.so",
             f"cpython-{free_abi}-darwin.so", "lib_cageforge.dylib"),
            ("x86_64-pc-windows-msvc", "win_amd64", "pyd", f"cp{free_abi}-win_amd64.pyd", "_cageforge.dll"),
            ("aarch64-pc-windows-msvc", "win_arm64", "pyd", f"cp{free_abi}-win_arm64.pyd", "_cageforge.dll"),
        ):
            for tags, suffix, wrong in ((regular, module_a, module_b), (free, module_b, module_a)):
                with self.subTest(target=target, tags=tags):
                    path = Path(f"cageforge-1.0-{tags}-{platform}.whl")
                    module = f"cageforge/_cageforge.{suffix}"
                    raw = f"cageforge/native/{resource_name(target)}/{duplicate}"
                    self.assertEqual(wheel_extension(path, [module], target), module)
                    for members in ([], [module, raw], [raw], [f"cageforge/_cageforge.{wrong}"]):
                        with self.assertRaises(SystemExit, msg=members):
                            wheel_extension(path, members, target)


if __name__ == "__main__":
    unittest.main()
