# SPDX-License-Identifier: Apache-2.0
"""Native bundle layout and the host/target choices shared by CI and dist checks."""

ARCHES = ("x86_64", "aarch64")
PLATFORMS = {
    "unknown-linux-gnu": ("linux", ["cageforge-linux-helper"]),
    "apple-darwin": ("macos", ["cageforge-macos-helper"]),
    "pc-windows-msvc": ("windows", ["cageforge-windows-setup.exe", "cageforge-windows-command-runner.exe"]),
}
TARGETS = {f"{arch}-{suffix}": info for suffix, info in PLATFORMS.items() for arch in ARCHES}
SYSTEMS = {system: helpers for system, helpers in PLATFORMS.values()}
WINDOWS_EXES = ["cageforge-cli.exe", *SYSTEMS["windows"]]
JVM_LIBRARIES = {
    "linux": "libcageforge_java.so",
    "macos": "libcageforge_java.dylib",
    "windows": "cageforge_java.dll",
}
# CLI checks parse TOML with the standard library. Keep their interpreter
# independent of the stable ABI floor and the free-threaded wheel.
CI_PYTHON_VERSION = "3.11"
PYTHON_VERSIONS = {"abi3": "3.10", "free_threaded": "3.14t"}


def python_build_versions(target):
    # setup-python has no Windows ARM64 build at the current ABI floor.
    # Only the build interpreter changes. PyO3 still targets the same ABI.
    if target == "aarch64-pc-windows-msvc":
        return {**PYTHON_VERSIONS, "abi3": "3.11"}
    return PYTHON_VERSIONS


def resource_name(target):
    return TARGETS[target][0] + "-" + target.split("-")[0]


def archive_name(target):
    return f"cageforge-helpers-{target}" + (".zip" if TARGETS[target][0] == "windows" else ".tar.xz")


def bundle_name(target):
    return "helpers-" + target
