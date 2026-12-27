#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check Python sources against the checkout and native resources against verified helpers."""
import argparse
from pathlib import Path
from zipfile import ZipFile

import native
from native import require
from targets import JVM_LIBRARIES, PYTHON_VERSIONS, TARGETS, bundle_name, resource_name

FREE_ABI = PYTHON_VERSIONS["free_threaded"].replace(".", "")
REGULAR_TAGS = ("cp" + PYTHON_VERSIONS["abi3"].replace(".", ""), "abi3")
FREE_TAGS = ("cp" + FREE_ABI.removesuffix("t"), "cp" + FREE_ABI)
WHEEL_SOURCES = ("cageforge/__init__.py", "cageforge/_cageforge.pyi", "cageforge/py.typed")


def wheel_tags(path):
    return tuple(path.stem.split("-")[-3:-1])


def check_wheel_pair(paths):
    tags = [wheel_tags(path) for path in paths]
    require(len(tags) == 2 and set(tags) == {REGULAR_TAGS, FREE_TAGS},
            f"expected one regular and one free-threaded wheel, found {tags}")


def check_wheel_metadata(path, members):
    metadata = [name for name in members if name.endswith(".dist-info/METADATA")]
    require(len(metadata) == 1, f"{path} expected one dist-info directory, found {metadata}")
    dist_info = metadata[0].split("/", 1)[0]
    required = {
        "LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md",
        f"{dist_info}/licenses/LICENSE", f"{dist_info}/licenses/NOTICE",
        *WHEEL_SOURCES,
    }
    missing = required.difference(members)
    require(not missing, f"{path} missing wheel members: {sorted(missing)}")


def wheel_extension(path, members, target):
    # Maturin already puts the Rust module in the Python package. A raw
    # cdylib under native/ would add a second, possibly incompatible build.
    libraries = [n for n in members if n.lower().endswith((".so", ".pyd", ".dll", ".dylib"))]
    require(len(libraries) == 1, f"{path} expected one Python extension, found {libraries}")
    extension = libraries[0]
    system, _ = TARGETS[target]
    tags = wheel_tags(path)
    if system == "windows":
        # pip selects the wheel by platform tag and the interpreter loads the
        # free-threaded module by its exact suffix. PE headers alone miss both.
        arch = target.split("-", 1)[0]
        platform = {"x86_64": "win_amd64", "aarch64": "win_arm64"}[arch]
        require(path.stem.rsplit("-", 1)[-1] == platform, f"{path} expected platform {platform}")
        valid = extension == {
            REGULAR_TAGS: "cageforge/_cageforge.pyd",
            FREE_TAGS: f"cageforge/_cageforge.cp{FREE_ABI}-{platform}.pyd",
        }.get(tags)
    elif tags == REGULAR_TAGS:
        valid = extension == "cageforge/_cageforge.abi3.so"
    else:
        prefix = f"cageforge/_cageforge.cpython-{FREE_ABI}-"
        valid = (tags == FREE_TAGS and extension.startswith(prefix)
                 and extension.count("/") == 1 and extension.endswith(".so"))
    require(valid, f"{path} wrong extension for {system} {tags}: {extension}")
    return extension


def check(path, helpers, target):
    wheel = path.suffix == ".whl"
    require(path.suffix == ".jar" or (wheel and target), f"unexpected package {path}")
    root = "cageforge/native/" if wheel else "META-INF/native/"
    with ZipFile(path) as archive:
        members = [name for name in archive.namelist() if not name.endswith("/")]
        require(len(members) == len(set(members)), f"{path} duplicate entries")
        if wheel:
            check_wheel_metadata(path, members)
            # An older extension and its matching stub can pass the installed
            # import checks together. Bind each wheel to this checkout too.
            for member in WHEEL_SOURCES:
                source = native.ROOT / "crates/bindings/cageforge-python/python" / member
                require(source.is_file(), f"missing checkout source {source}")
                require(archive.read(member) == source.read_bytes(), f"{path} changed {member}")
        expected = set()
        for triple in [target] if target else TARGETS:
            system, _ = TARGETS[triple]
            prefix = f"{root}{resource_name(triple)}/"
            bundle = helpers if target else helpers / bundle_name(triple)
            files = native.payload(triple, bundle)
            if wheel:
                library = wheel_extension(path, members, triple)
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
    parser.add_argument("--wheel-pair", action="store_true", help="Require both release wheels")
    parser.add_argument("packages", type=Path, nargs="+")
    args = parser.parse_args()
    if args.wheel_pair:
        check_wheel_pair(args.packages)
    for path in args.packages:
        check(path, args.helpers, args.target)


if __name__ == "__main__":
    main()
