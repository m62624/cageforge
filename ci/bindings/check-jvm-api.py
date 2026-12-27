#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the compiled JVM contract, including overloads, generics and nullability.

Run with --list for the operation inventory. To review an intentional API
change, use --print and inspect the diff against jvm-api.txt before updating it.
The Gradle bridge test independently matches JNI declarations to the Rust ABI.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

CONTRACT = Path(__file__).with_name("jvm-api.txt")
PACKAGE = "ai.cageforge."
BRIDGE = {"NativeBridge", "NativeBridge$Options"}


def disassemble(jar: Path) -> str:
    with ZipFile(jar) as archive:
        classes = sorted(
            path[:-6].replace("/", ".")
            for path in archive.namelist()
            if path.startswith("ai/cageforge/") and path.endswith(".class")
        )
    if not classes or len(classes) != len(set(classes)):
        raise SystemExit("JVM API: missing or duplicated Cageforge classes")
    return subprocess.check_output(
        [
            "javap",
            "-J-Duser.language=en",
            "-J-Duser.country=US",
            "-J-Dfile.encoding=UTF-8",
            "-p",
            "-v",
            "-classpath",
            str(jar),
            *classes,
        ],
        encoding="utf-8",
    )


def annotations(member: str) -> str:
    """Preserve indexes, including unannotated primitive parameters."""
    result = []
    target = "return"
    for line in member.splitlines():
        token = line.strip()
        if match := re.fullmatch(r"parameter (\d+):", token):
            target = match[1]
        elif token in {
            "org.jetbrains.annotations.Nullable",
            "org.jetbrains.annotations.NotNull",
        }:
            result.append(target + ("?" if token.endswith(".Nullable") else "!"))
    return " [" + ",".join(result) + "]" if result else ""


def signatures(bytecode: str) -> tuple[list[str], set[str]]:
    api = []
    operations = set()
    for section in re.split(r"(?m)^Classfile ", bytecode)[1:]:
        header = re.search(
            r"(?m)^([^\n]*?\b(?:class|interface) ai\.cageforge\.([\w$]+).*)$", section
        )
        if header is None:
            raise SystemExit(
                f"JVM API: unrecognized class in {section.splitlines()[0]}"
            )
        declaration, owner = header.groups()
        bridge = owner in BRIDGE
        if bridge and declaration.startswith("public "):
            raise SystemExit(f"JVM API: {owner} must remain package private")
        if not bridge and not declaration.startswith("public "):
            continue
        # The constant pool precedes the body. javap indents each member exactly
        # twice and its descriptor, flags, code and annotations at least four times.
        body = section.split("\n{", 1)[1].split("\n}", 1)[0]
        api.append(declaration.replace(PACKAGE, ""))
        for member in re.split(r"(?m)^  (?=\S)", body)[1:]:
            signature, descriptor, flags = member.splitlines()[:3]
            if "ACC_PRIVATE" in flags or signature == "static {};":
                continue
            if "ACC_SYNTHETIC" in flags:
                # An explicit @JvmSynthetic function may be public in Kotlin
                # while invisible to Java. Keep reviewed hidden declarations
                # separate from exports. Ignore JVM compiler plumbing.
                name = signature.partition("(")[0].split()[-1]
                if (
                    "ACC_PUBLIC" in flags
                    and "ACC_BRIDGE" not in flags
                    and "DefaultConstructorMarker" not in signature
                    and not name.startswith("access$")
                    and not name.endswith(("$default", "$annotations"))
                ):
                    hidden = signature.removesuffix(";").replace(PACKAGE, "")
                    api.append(f"@JvmSynthetic {owner}  {hidden}")
                continue
            if (
                not bridge
                and "ACC_PUBLIC" not in flags
                and "ACC_PROTECTED" not in flags
            ):
                continue
            signature = signature.removesuffix(";").replace(PACKAGE, "")
            name = signature.split("(")[0].split()[-1]
            operation = f"{owner}.{name}"
            if not bridge:
                operations.add(operation.replace("$", "."))
            # The human-readable declaration includes generic arguments. Also
            # pin the exact erased JNI descriptor, including object/array types.
            extra = (
                " " + descriptor.split(": ", 1)[1] if bridge else annotations(member)
            )
            api.append(f"{owner}  {signature}{extra}")
    return sorted(api), operations


def compare(expected: list[str], actual: list[str]) -> str:
    return "\n".join(
        difflib.unified_diff(
            expected,
            actual,
            fromfile="expected JVM API",
            tofile="compiled JAR",
            n=0,
            lineterm="",
        )
    )


def check_fixtures(bytecode: str, expected: list[str]) -> None:
    # Simulate Kotlin-only Session.command() by hiding the no-argument
    # overload as @JvmSynthetic. The list overload and $default still exist.
    overload = "public final ai.cageforge.Command command();"
    start = bytecode.index(overload, bytecode.index("/ai/cageforge/Session.class"))
    flags = bytecode.index("ACC_PUBLIC", start)
    hidden = bytecode[:flags] + "ACC_SYNTHETIC" + bytecode[flags + len("ACC_PUBLIC") :]
    for changed, missing in (
        (hidden, "Session  public final Command command()"),
        (
            bytecode[:start]
            + "public final void kotlinOnly();\n"
            + "    descriptor: ()V\n    flags: ACC_PUBLIC, ACC_SYNTHETIC\n  "
            + bytecode[start:],
            "@JvmSynthetic Session  public final void kotlinOnly()",
        ),
        (
            bytecode.replace("DomainAccess ALLOW;", "DomainAccess UNKNOWN;"),
            "DomainAccess ALLOW",
        ),
        (
            bytecode.replace("timeout(java.time.Duration);", "timeout(long);"),
            "timeout(java.time.Duration)",
        ),
    ):
        delta = compare(expected, signatures(changed)[0])
        if missing not in delta:
            raise SystemExit(f"JVM API: negative fixture missed {missing}")


def write_abi(directory: Path, target: str, jar: Path, operations: set[str]) -> None:
    if not re.fullmatch(r"(linux|macos|windows)-(x86_64|aarch64)", target):
        raise SystemExit("Set the target of this JVM package before recording evidence")
    revision = os.environ.get("CAGEFORGE_REVISION")
    if not revision:
        revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=CONTRACT.parents[2], text=True
        ).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise SystemExit("Invalid JVM ABI evidence revision")
    platform, architecture = target.split("-")
    record = {
        "id": "jvm-abi",
        "language": "jvm",
        "os": platform,
        "architecture": architecture,
        "target": target,
        "revision": revision,
        "package": jar.name,
        "sha256": hashlib.sha256(jar.read_bytes()).hexdigest(),
        "contract_sha256": hashlib.sha256(CONTRACT.read_bytes()).hexdigest(),
        "exports": sorted(operations),
        "status": "passed",
    }
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"jvm-abi-{target}.json").write_text(
        json.dumps(record, sort_keys=True) + "\n", encoding="utf-8"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jar", type=Path)
    parser.add_argument(
        "--target", default=os.environ.get("CAGEFORGE_JVM_EXPECTED_TARGET", "")
    )
    parser.add_argument("--evidence-dir", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--list", action="store_true", help="print verified Class.method names"
    )
    mode.add_argument("--print", action="store_true", help="print contract for review")
    args = parser.parse_args()
    bytecode = disassemble(args.jar)
    api, operations = signatures(bytecode)
    if args.print:
        print(*api, sep="\n")
        return
    expected = CONTRACT.read_text(encoding="utf-8").splitlines()
    if delta := compare(expected, api):
        raise SystemExit(f"JVM API ({sys.platform})\n{delta}")
    if args.list:
        print(*sorted(operations), sep="\n")
        return
    check_fixtures(bytecode, expected)
    if args.evidence_dir:
        write_abi(args.evidence_dir, args.target, args.jar, operations)
    print(f"JVM API: {len(api)} signatures and negative fixtures verified")


if __name__ == "__main__":
    main()
