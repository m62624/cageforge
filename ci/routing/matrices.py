# SPDX-License-Identifier: Apache-2.0
"""Select hosts for common checks, native binding consumers and CLI cross builds."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dist"))
from targets import CI_PYTHON_VERSION, PYTHON_VERSIONS, SYSTEMS, TARGETS

HOSTS = {
    "linux": ("Linux", "ubuntu-24.04"),
    "macos": ("macOS", "macos-latest"),
    "windows": ("Windows", "windows-2025"),
}

# The required native engine comes from the assigned machine. In particular,
# the server runner tests ACL while an MXC host must report both engines.
BINDING_MACHINES = {
    "ubuntu-24.04": ("x86_64-unknown-linux-gnu", "linux"),
    "macos-latest": ("aarch64-apple-darwin", "macos"),
    "windows-2025": ("x86_64-pc-windows-msvc", "acl"),
}


def hosts(systems, consumers):
    return [{"target": name, "runner": runner, "share": key in consumers}
            for key, (name, runner) in HOSTS.items() if key in systems]


def cli_hosts(systems):
    # Linux always uses the separate trusted VM workflow.
    return [{"runner": runner} for key, (_, runner) in HOSTS.items()
            if key in systems and key != "linux"]


def bindings(systems):
    return [{"target": name, "runner": runner, "backend": BINDING_MACHINES[runner][1],
             "feature_args": "--features linux-bundled-bubblewrap" if key == "linux" else ""}
            for key, (name, runner) in HOSTS.items() if key in systems]


def python_bindings(systems):
    return [{**host, "variant": variant, "python": version}
            for host in bindings(systems) for variant, version in PYTHON_VERSIONS.items()]


def builds(systems, common_hosts):
    shared = {(host["runner"], host["target"]) for host in common_hosts if host["share"]}
    rows = []
    for target, (system, _) in TARGETS.items():
        if system not in systems:
            continue
        name, runner = HOSTS[system]
        if system == "macos":
            runner = "macos-26-intel" if target.startswith("x86_64-") else "macos-26"
        # Cross builds need their own helper even on the same runner.
        reuse = (runner, name) in shared and BINDING_MACHINES[runner][0] == target
        rows.append(dict(target=target, runner=runner,
                         helper_host=name if reuse else "",
                         feature="linux-bundled-bubblewrap" if system == "linux" else "config",
                         zig=system == "linux" and target.startswith("aarch64-")))
    return rows
