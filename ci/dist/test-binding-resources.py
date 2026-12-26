# SPDX-License-Identifier: Apache-2.0
"""Check the wheel layout for both CPython ABIs without a native build."""
from pathlib import Path
from runpy import run_path
import unittest

from targets import PYTHON_VERSIONS, TARGETS, python_build_versions

audit = run_path(str(Path(__file__).with_name("check-binding-resources.py")))
regular = "cp" + PYTHON_VERSIONS["abi3"].replace(".", "") + "-abi3"
free_abi = PYTHON_VERSIONS["free_threaded"].replace(".", "")
free = f"cp{free_abi[:-1]}-cp{free_abi}"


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
                   "cageforge/_cageforge.pyi", f"{info}/METADATA", f"{info}/licenses/LICENSE",
                   f"{info}/licenses/NOTICE"}
        check = audit["check_wheel_metadata"]
        check(path, members)
        for name in members:
            with self.assertRaises(SystemExit, msg=name):
                check(path, members - {name})
        with self.assertRaises(SystemExit):
            check(path, members | {"other.dist-info/METADATA"})

    def test_only_the_importable_extension_is_shipped(self):
        wheel_extension = audit["wheel_extension"]
        for system, module_a, module_b, duplicate in (
            ("linux", "abi3.so", f"cpython-{free_abi}-x86_64-linux-gnu.so", "lib_cageforge.so"),
            ("macos", "abi3.so", f"cpython-{free_abi}-darwin.so", "lib_cageforge.dylib"),
            ("windows", "pyd", f"cp{free_abi}-win_amd64.pyd", "_cageforge.dll"),
        ):
            for tags, suffix, wrong in ((regular, module_a, module_b), (free, module_b, module_a)):
                with self.subTest(system=system, tags=tags):
                    path = Path(f"cageforge-1.0-{tags}-platform.whl")
                    module = f"cageforge/_cageforge.{suffix}"
                    raw = f"cageforge/native/{system}-x86_64/{duplicate}"
                    self.assertEqual(wheel_extension(path, [module], system), module)
                    for members in ([], [module, raw], [raw], [f"cageforge/_cageforge.{wrong}"]):
                        with self.assertRaises(SystemExit, msg=members):
                            wheel_extension(path, members, system)


if __name__ == "__main__":
    unittest.main()
