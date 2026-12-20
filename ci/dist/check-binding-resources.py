#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare the native resources of a wheel or JAR with the verified helper bundles."""
import argparse
from pathlib import Path
import runpy
from zipfile import ZipFile

native = runpy.run_path(str(Path(__file__).with_name("prepare-native-helpers.py")))
require = native["require"]
targets = native["TARGETS"]
libraries = {
    "linux": ("lib_cageforge.so", "libcageforge_java.so"),
    "macos": ("lib_cageforge.dylib", "libcageforge_java.dylib"),
    "windows": ("_cageforge.dll", "cageforge_java.dll"),
}


def check(path, helpers, target):
    wheel = path.suffix == ".whl"
    require(path.suffix == ".jar" or (wheel and target), f"unexpected package {path}")
    root = "cageforge/native/" if wheel else "META-INF/native/"
    with ZipFile(path) as archive:
        members = [name for name in archive.namelist() if not name.endswith("/")]
        require(len(members) == len(set(members)), f"{path} duplicate entries")
        expected = set()
        for triple in [target] if target else targets:
            system, _ = targets[triple]
            prefix = f"{root}{system}-{triple.split('-')[0]}/"
            bundle = helpers if target else helpers / ("helpers-" + triple)
            files = native["payload"](triple, bundle)
            library = prefix + libraries[system][0 if wheel else 1]
            expected.add(library)
            if wheel and system == "linux":
                expected.add(prefix + "bubblewrap-COPYING")
            if wheel:
                extensions = [n for n in members if n.startswith("cageforge/_cageforge.")
                              and n.endswith((".so", ".pyd"))]
                require(len(extensions) == 1, f"{path} CPython extension: {extensions}")
            else:
                extensions = []
            for name, data in files.items():
                entry = prefix + name
                expected.add(entry)
                actual = archive.read(entry)
                if name == "bwrap.sha256":
                    actual = actual.strip()
                require(actual == data, f"{path} changed {entry}")
            for entry in [library, *extensions]:
                data = archive.read(entry)
                native["verify_architecture"](triple, entry, data)
                for name, binary in files.items():
                    if not name.endswith(".sha256"):
                        require(binary not in data, f"{path} {entry} embeds a second {name}")
                print(f"{entry} {len(data)} bytes")
        actual = {name for name in members if name.startswith(root)}
        require(actual == expected, f"{path} unexpected or missing resources: {actual ^ expected}")
        print(f"{path.name} {path.stat().st_size} bytes, {len(expected)} native resources verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=targets, help="Single-target wheel or local JAR")
    parser.add_argument("--helpers", type=Path, required=True)
    parser.add_argument("packages", type=Path, nargs="+")
    args = parser.parse_args()
    for path in args.packages:
        check(path, args.helpers, args.target)


if __name__ == "__main__":
    main()
