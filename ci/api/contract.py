#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Connect the compiled Rust surface, both binding inventories and native tests."""

import json
from pathlib import Path
import re
import runpy
import sys

import binding_evidence
import facade
import facade_docs
import jvm_api
import python_api
import rust_api

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "ci/cli"))
import config_evidence

TARGETS = {"linux", "macos", "windows-acl", "windows-mxc"}
# Map removals since the baseline to their replacement operations.
REMOVED = {
    # Readable files can supply code under the ordinary path policy.
    "cageforge_backend_api::BackendCapability.FilesystemExecutableMapping": "policy.paths",
    "cageforge_config::ResolvedProfile.executable_roots": "policy.paths",
    "cageforge_permissions::FilesystemOperation.MapExecutable": "policy.paths",
    "cageforge_policy::PathResolutionContext.executable_roots": "policy.paths",
    "cageforge_policy::PathResolutionContext.with_executable_root": "policy.paths",
    "cageforge_policy_compose::EffectivePathContext.executable_roots": "policy.paths",
    "cageforge_macos::MacosFilesystemError.ExecutableRootMissing": "diagnostics.errors",
    "cageforge_macos::MacosFilesystemError.ExecutableRootNotDirectory": "diagnostics.errors",
    "cageforge_macos::MacosFilesystemError.ExecutableRootNotReadable": "diagnostics.errors",
    "cageforge_macos::MacosFilesystemError.InvalidExecutableRoot": "diagnostics.errors",
    "cageforge_macos::MacosFilesystemError.ProgramRequiresExecutableRoot": "diagnostics.errors",
    # Pre-JNI diagnostics now belong to the JVM loader.
    "cageforge::PackagedNativeResource.LinuxJvmLibrary": "diagnostics.errors",
    "cageforge::PackagedNativeResource.MacosJvmLibrary": "diagnostics.errors",
    "cageforge::PackagedNativeResource.WindowsJvmLibrary": "diagnostics.errors",
}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=jvm_api.unique)


def require(ok, context):
    if not ok:
        raise ValueError(context)


def qualified(name):
    return name if "::" in name else "cageforge::" + name


def scenarios():
    consumers = runpy.run_path(str(ROOT / "ci/bindings/rust-consumers.py"))
    names = set(facade.discover())
    names.update(consumers["EXAMPLES"]["windows"])
    names.update(consumers["DOCUMENTS"]["windows"].values())
    names.update(op.removeprefix("python-") for op in binding_evidence.PYTHON["OPERATIONS"])
    names.add("gateway-timeout")
    # These two storage tests need a private temporary directory on the host.
    for file in ("owner_directory", "launch/approvals"):
        source = (ROOT / f"crates/cageforge/tests/{file}.rs").read_text(encoding="utf-8")
        names.update(re.findall(r"#\[test\]\s+fn (\w+)\(", source))
    return names


def documents():
    return {
        case["operation"].split("#")[0]
        for system in rust_api.TARGETS
        for suite in ("build", "offline", "network")
        for case in config_evidence.inventory(suite, system)
    }


def classify_delta(operations, inventory, classified):
    surface = inventory["surface"]
    for owner, groups in inventory["since_0_17"].items():
        for systems, delta in groups.items():
            for item in delta.split():
                name = owner if item[1:] == "@" else owner + "." + item[1:]
                if item.startswith("-"):
                    require(REMOVED.get(name) in operations, f"{name}: unmapped Rust removal")
                    continue
                # A platform or config crate may expose an existing facade type.
                # Check its own signatures too. An added method is never an alias.
                alias = "cageforge::" + owner.partition("::")[2]
                if item == "+@" and alias != owner and alias in surface and all(
                    not row["members"] for row in surface[owner]
                ):
                    continue
                require(name in classified, f"{name}: unclassified Rust change on {systems}")


def verify(operations, rust, python, jvm, tests, configs, inventory):
    for language, actual in [("Python", python), ("Java/Kotlin", jvm)]:
        difference = operations.keys() ^ actual.keys()
        require(not difference, f"{language}: unmatched operations {sorted(difference)}")
    classified = set()
    for name, row in operations.items():
        require(row["kind"] in {"runtime", "platform", "configuration", "adapter"},
                f"{name}: unknown category")
        for field in ("inputs", "default", "result", "errors", "test"):
            require(isinstance(row.get(field), str) and row[field].strip(), f"{name}: missing {field}")
        require(python[name] and jvm[name], f"{name}: missing binding entry point")
        targets = set(row.get("targets", TARGETS))
        require(targets and targets <= TARGETS, f"{name}: invalid targets {targets}")
        if row["kind"] == "platform":
            require("targets" in row, f"{name}: expected explicit native targets")
        if "toml" in row:
            require(row["toml"] in configs, f"{name}: no TOML scenario for {row['toml']}")
        require(row["test"] in tests | configs, f"{name}: unknown test {row['test']}")
        members = [qualified(m) for m in row["rust"]]
        require(members and len(members) == len(set(members)), f"{name}: invalid Rust entry points")
        missing = set(members) - rust
        require(not missing, f"{name} Rust: missing {sorted(missing)}")
        classified.update(members)
    classify_delta(operations, inventory, classified)


def main():
    # Check snippet registration locally without building native consumers.
    for system in ("linux", "darwin", "windows"):
        facade_docs.discover(system)
    operations = read(HERE / "operations.json")
    inventory = read(rust_api.CONTRACT)
    python, jvm = python_api.check(), jvm_api.check()
    jvm_api.negative_controls()
    configs = documents()
    verify(operations, rust_api.exports(), python, jvm, scenarios(), configs, inventory)
    fields = read(ROOT / "ci/cli/config-fields.json")
    covered = {field for group in fields.values() for field in group}
    require("RawGatewayConfig.dns_timeout_ms" in covered, "missing gateway timeout coverage")
    print(f"Classified {len(operations)} operations across Rust, Python, Java and Kotlin. "
          f"Native suites cover {len(configs)} TOML files and {len(covered)} fields.")


if __name__ == "__main__":
    main()
