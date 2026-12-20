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
LIBRARIES = {
    "linux": ("lib_cageforge.so", "libcageforge_java.so"),
    "macos": ("lib_cageforge.dylib", "libcageforge_java.dylib"),
    "windows": ("_cageforge.dll", "cageforge_java.dll"),
}


def resource_name(target):
    return TARGETS[target][0] + "-" + target.split("-")[0]


def archive_name(target):
    return f"cageforge-helpers-{target}" + (".zip" if TARGETS[target][0] == "windows" else ".tar.xz")


def bundle_name(target):
    return "helpers-" + target
