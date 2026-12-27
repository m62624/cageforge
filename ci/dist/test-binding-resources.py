# SPDX-License-Identifier: Apache-2.0
"""Check the wheel layout for both CPython ABIs without a native build."""
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import native
from targets import PYTHON_VERSIONS, TARGETS, python_build_versions, resource_name

audit = run_path(str(Path(__file__).with_name("check-binding-resources.py")))
regular = "cp" + PYTHON_VERSIONS["abi3"].replace(".", "") + "-abi3"
free_abi = PYTHON_VERSIONS["free_threaded"].replace(".", "")
free = f"cp{free_abi[:-1]}-cp{free_abi}"


def write_wheel(path, files):
    with ZipFile(path, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)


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
                    write_wheel(wheel, contents)
                    audit["check"](wheel, root, target)
                    with patch.object(native, "ROOT", root):
                        with self.assertRaisesRegex(SystemExit, "missing checkout source"):
                            audit["check"](wheel, root, target)
                    for name, data in sources.items():
                        with self.subTest(wheel=wheel.name, member=name):
                            write_wheel(wheel, {k: v for k, v in contents.items() if k != name})
                            with self.assertRaisesRegex(SystemExit, "missing wheel members"):
                                audit["check"](wheel, root, target)
                            write_wheel(wheel, contents | {name: data + b"# stale\r\n"})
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
