# SPDX-License-Identifier: Apache-2.0
"""Check the wheel layout for both CPython ABIs without a native build."""
from pathlib import Path
from runpy import run_path
import unittest

wheel_extension = run_path(str(Path(__file__).with_name("check-binding-resources.py")))["wheel_extension"]


class WheelLayout(unittest.TestCase):
    def test_only_the_importable_extension_is_shipped(self):
        for system, regular, free, duplicate in (
            ("linux", "abi3.so", "cpython-314t-x86_64-linux-gnu.so", "lib_cageforge.so"),
            ("macos", "abi3.so", "cpython-314t-darwin.so", "lib_cageforge.dylib"),
            ("windows", "pyd", "cp314t-win_amd64.pyd", "_cageforge.dll"),
        ):
            for tags, suffix, wrong in (("cp310-abi3", regular, free), ("cp314-cp314t", free, regular)):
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
