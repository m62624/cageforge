#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compare the native resources of a wheel or JAR with the verified helper bundles."""
import argparse
from pathlib import Path
from zipfile import ZipFile

import native
from native import require
from targets import JVM_LIBRARIES, TARGETS, bundle_name, resource_name


def wheel_extension(path, members, system):
    # Maturin already puts the Rust module in the Python package. A raw
    # cdylib under native/ would add a second, possibly incompatible build.
    libraries = [n for n in members if n.lower().endswith((".so", ".pyd", ".dll", ".dylib"))]
    require(len(libraries) == 1, f"{path} expected one Python extension, found {libraries}")
    extension = libraries[0]
    windows = system == "windows"
    tags = path.stem.split("-")[-3:-1]
    if tags == ["cp310", "abi3"]:
        valid = extension == "cageforge/_cageforge." + ("pyd" if windows else "abi3.so")
    else:
        prefix = "cageforge/_cageforge." + ("cp314t-" if windows else "cpython-314t-")
        valid = (tags == ["cp314", "cp314t"] and extension.startswith(prefix)
                 and extension.count("/") == 1 and extension.endswith(".pyd" if windows else ".so"))
    require(valid, f"{path} wrong extension for {system} {tags}: {extension}")
    return extension


def check(path, helpers, target):
    wheel = path.suffix == ".whl"
    require(path.suffix == ".jar" or (wheel and target), f"unexpected package {path}")
    root = "cageforge/native/" if wheel else "META-INF/native/"
    with ZipFile(path) as archive:
        members = [name for name in archive.namelist() if not name.endswith("/")]
        require(len(members) == len(set(members)), f"{path} duplicate entries")
        expected = set()
        for triple in [target] if target else TARGETS:
            system, _ = TARGETS[triple]
            prefix = f"{root}{resource_name(triple)}/"
            bundle = helpers if target else helpers / bundle_name(triple)
            files = native.payload(triple, bundle)
            if wheel:
                library = wheel_extension(path, members, system)
                if system == "linux":
                    expected.add(prefix + "bubblewrap-COPYING")
            else:
                library = prefix + JVM_LIBRARIES[system]
                expected.add(library)
            data = archive.read(library)
            native.verify_architecture(triple, library, data)
            print(f"{library} {len(data)} bytes")
            for name, binary in files.items():
                entry = prefix + name
                expected.add(entry)
                actual = archive.read(entry)
                if name == "bwrap.sha256":
                    actual = actual.strip()
                require(actual == binary, f"{path} changed {entry}")
                if not name.endswith(".sha256"):
                    require(binary not in data, f"{path} {library} embeds a second {name}")
        actual = {name for name in members if name.startswith(root)}
        require(actual == expected, f"{path} unexpected or missing resources: {actual ^ expected}")
        print(f"{path.name} {path.stat().st_size} bytes, {len(expected)} native resources verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, help="Single-target wheel or local JAR")
    parser.add_argument("--helpers", type=Path, required=True)
    parser.add_argument("packages", type=Path, nargs="+")
    args = parser.parse_args()
    for path in args.packages:
        check(path, args.helpers, args.target)


if __name__ == "__main__":
    main()
