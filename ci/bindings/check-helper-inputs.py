#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A shared Cargo cache must not transfer helper pins between source packages."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

PROBE = """
#[cfg(native_assets)]
const PINS: &str = include_str!(concat!("../native-assets/", env!("CAGEFORGE_TARGET"), "/manifest.json"));
#[cfg(not(native_assets))]
const PINS: &str = "absent";
fn main() { println!("{PINS}"); }
"""


def make_source(folder: Path, script: Path, host: str, pins: str) -> None:
    (folder / "src").mkdir(parents=True)
    (folder / "Cargo.toml").write_text(
        '[package]\nname="helper-input-probe"\nversion="0.1.0"\nedition="2024"\n[workspace]\n',
        encoding="utf-8",
    )
    shutil.copyfile(script, folder / "build.rs")
    (folder / "src/main.rs").write_text(PROBE, encoding="utf-8")
    if pins != "absent":
        assets = folder / "native-assets" / host
        assets.mkdir(parents=True)
        (assets / "manifest.json").write_text(pins, encoding="utf-8")

    # Reproduce an archive extracted with older mtimes. A rebuild caused by
    # new source timestamps would hide use of a stale build-script result.
    for path in folder.rglob("*"):
        os.utime(path, (1_600_000_000, 1_600_000_000))


def main() -> None:
    host = subprocess.check_output(
        ["rustc", "--print", "host-tuple"], text=True
    ).strip()
    for system in ("linux", "windows", "macos"):
        script = ROOT / f"crates/cageforge-{system}/build.rs"
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            order = ("staged", "absent", "staged", "other", "absent", "other")
            for name in sorted(set(order)):
                make_source(base / name, script, host, name)
            for name in order:
                observed = subprocess.check_output(
                    [
                        "cargo",
                        "run",
                        "--offline",
                        "--quiet",
                        "--target-dir",
                        str(base / "target"),
                    ],
                    cwd=base / name,
                    text=True,
                ).strip()
                if observed != name:
                    raise AssertionError(
                        f"{system} build.rs native assets on {host}: expected {name}, got {observed}"
                    )
        print(f"{system} build.rs selects the current package's helper pins")


if __name__ == "__main__":
    main()
