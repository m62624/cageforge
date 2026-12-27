#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Map reviewed public Java and Kotlin declarations to the operation inventory.

check-jvm-api.py derives the signature snapshot from the actual JAR on each
host. This independently maintained mapping checks the snapshot in both
directions, including types without callable members and enum constants.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

MAPPING = Path(__file__).with_name("jvm-api.json")
CONTRACT = MAPPING.parents[1] / "bindings/jvm-api.txt"


def unique(pairs: list[tuple[str, object]]) -> dict:
    entries = {}
    for key, value in pairs:
        if key in entries:
            raise ValueError(f"Java/Kotlin: duplicate inventory key {key}")
        entries[key] = value
    return entries


def declarations(lines: list[str]) -> tuple[set[str], set[str]]:
    types = set()
    members = set()
    companions = set()
    for line in lines:
        if line.startswith(
            (
                "NativeBridge  ",
                "NativeBridge$Options  ",
                "final class NativeBridge",
                "@JvmSynthetic ",
            )
        ):
            continue
        if match := re.match(r"^public .*?(?:class|interface) ([\w$]+)", line):
            owner = match[1]
            types.add(owner.replace("$", "."))
            if owner.endswith("$Companion"):
                companions.add(owner.removesuffix("$Companion"))
            continue
        owner, sep, signature = line.partition("  ")
        if not sep or not signature.startswith(("public ", "protected ")):
            raise ValueError(f"Java/Kotlin: unknown JVM signature {line}")
        # javap appends a nullability vector to fields and methods. Overloads
        # share an operation, but every descriptor is checked at JAR build time.
        name = signature.split(" [", 1)[0].split("(", 1)[0].split()[-1]
        members.add(f"{owner}.{name}".replace("$", "."))

    # Kotlin calls Companion methods. Java uses the corresponding @JvmStatic
    # methods. Compare full overloads, including argument and return nullability.
    for owner in sorted(companions):
        java_prefix = f"{owner}  public static final "
        kotlin_prefix = f"{owner}$Companion  public final "
        java = {
            s[len(java_prefix) :]
            for s in lines
            if s.startswith(java_prefix) and "(" in s
        }
        kotlin = {s[len(kotlin_prefix) :] for s in lines if s.startswith(kotlin_prefix)}
        if java != kotlin:
            raise ValueError(
                f"{owner}: missing Java overloads {sorted(kotlin - java)}, "
                f"missing Kotlin overloads {sorted(java - kotlin)}"
            )
    return types, members


def verify(mapping: dict, lines: list[str]) -> dict[str, list[str]]:
    types, members = declarations(lines)
    covered_types, covered_members = set(), set()
    for operation, group in mapping.items():
        if set(group) != {"types", "exports"} or not group["exports"]:
            raise ValueError(f"{operation}: expected a Java/Kotlin entry point")
        for key, actual, covered in (
            ("types", types, covered_types),
            ("exports", members, covered_members),
        ):
            names = group[key]
            if names != sorted(set(names)):
                raise ValueError(f"{operation}: duplicate or unsorted JVM {key}")
            if duplicate := set(names) & covered:
                raise ValueError(
                    f"{operation}: JVM {key} assigned twice {sorted(duplicate)}"
                )
            if missing := set(names) - actual:
                raise ValueError(
                    f"{operation}: missing Java/Kotlin {key} {sorted(missing)}"
                )
            covered.update(names)
    if extra := (types - covered_types) | (members - covered_members):
        raise ValueError(f"Unclassified Java/Kotlin declarations {sorted(extra)}")
    return {operation: group["exports"] for operation, group in mapping.items()}


def check() -> dict[str, list[str]]:
    mapping = json.loads(MAPPING.read_text(encoding="utf-8"), object_pairs_hook=unique)
    lines = CONTRACT.read_text(encoding="utf-8").splitlines()
    return verify(mapping, lines)


def negative_controls() -> None:
    mapping = json.loads(MAPPING.read_text(encoding="utf-8"), object_pairs_hook=unique)
    lines = CONTRACT.read_text(encoding="utf-8").splitlines()
    sample = "Cageforge  public static final Cageforge fromToml(java.lang.String) [return!,0!]"
    kotlin = sample.replace("  public static final ", "$Companion  public final ")
    for expected, changed in (
        ("missing Java overloads", [line for line in lines if line != sample]),
        ("missing Kotlin overloads", [line for line in lines if line != kotlin]),
        ("session.apply", [line for line in lines if " void apply(" not in line]),
        ("Command.extra", [*lines, "Command  public final void extra()"]),
        ("NewType", [*lines, "public final class NewType"]),
        ("Access.EXTRA", [*lines, "Access  public static final Access EXTRA"]),
    ):
        try:
            verify(mapping, changed)
        except ValueError as error:
            if expected not in str(error):
                raise
        else:
            raise AssertionError(f"Java/Kotlin negative fixture missed {expected}")


if __name__ == "__main__":
    groups = check()
    negative_controls()
    exports = {entry for entries in groups.values() for entry in entries}
    print(
        f"Java and Kotlin: {len(exports)} exports across {len(groups)} operations verified"
    )
