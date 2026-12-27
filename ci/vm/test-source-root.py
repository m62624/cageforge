#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check source-root discovery before booting a Linux guest."""

import subprocess
import tempfile
from pathlib import Path

SELECTOR = Path(__file__).with_name("source-root.sh")


def check(base: Path, expected: Path | None) -> None:
    result = subprocess.run(
        ["bash", SELECTOR, base], check=False, text=True, capture_output=True
    )
    if expected is None:
        if result.returncode != 65 or result.stdout:
            raise AssertionError(f"accepted missing or ambiguous source: {result}")
    elif result.returncode or result.stdout != f"{expected}\n":
        raise AssertionError(f"expected source {expected}, got {result}")


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        (base / "specs").mkdir()
        check(base, None)
        wrapped = base / "workspace with spaces"
        wrapped.mkdir()
        (wrapped / "Cargo.toml").touch()
        check(base, wrapped)
        (base / "specs/Cargo.toml").touch()
        check(base, None)
        (base / "Cargo.toml").touch()
        check(base, base)
    print("Flat and wrapped VM source archives select the workspace")


if __name__ == "__main__":
    main()
