# SPDX-License-Identifier: Apache-2.0
"""Plan the CI jobs once, from both sides of the Git diff and explicit requests."""
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
import hashlib
import json
import os
import subprocess

import matrices
import reuse

ALL = set(matrices.SYSTEMS)
WINDOWS_PSEC = ("windows-psec-setup", "windows-psec-backend", "windows-psec-integration")
NATIVE = {f"cageforge-{os_name}": os_name for os_name in ALL} | {"cageforge-bwrap": "linux"}
SHARED = {"cageforge", "cageforge-config", "cageforge-backend-api", "cageforge-command",
          "cageforge-network-proxy", "cageforge-path", "cageforge-policy", "cageforge-policy-compose",
          "cageforge-permissions"}
CATALOG = "ci/artifacts.toml"
# Published API examples live in the guides, crate READMEs, rustdoc and
# configuration files. Classify the whole document, including deleted blocks.
GUIDES = {"README.md", "INSTALL.md", "ci/README.md"}
PROJECT_NOTES = {
    "specs/0001-project-charter-and-licensing.md",
    "specs/0002-source-provenance-and-file-headers.md",
    "specs/0004-upstream-review-tool.md",
}
PACKAGING = (
    ".github/workflows/bin-release.yml", ".github/workflows/cli-packages.yml",
    "ci/dist/*", "crates/cageforge-backend-api/src/helpers*", "crates/cageforge-*/src/helpers.rs",
    "crates/cageforge-*/build.rs", "crates/cageforge-cli/Cargo.toml", "crates/cageforge-cli/wix/*",
    "dist-workspace.toml", "Cargo.toml", "crates/cageforge-bwrap/assets/*",
    "crates/cageforge-*/src/bin/cageforge-*.rs", "crates/cageforge-*/Cargo.toml",
    ".github/workflows/release.yml", "ci/release/check-release-*",
)


@dataclass
class Plan:
    mode: str = "default"
    native: set = field(default_factory=set)
    common: set = field(default_factory=set)
    java: set = field(default_factory=set)
    python: set = field(default_factory=set)
    cli: set = field(default_factory=set)
    reasons: set = field(default_factory=set)
    cli_only: bool = False
    packages: bool = False
    catalog: bool = False
    metadata: bool = False

    def full(self, mode, reason):
        self.mode = mode
        self.reasons.add(reason)
        self.native.update(ALL)
        self.common.update(ALL)
        self.java.update(ALL)
        self.python.update(ALL)
        self.cli.update(ALL)

    def outputs(self):
        required = {"changes"}
        if self.common:
            required.update(("workspace", "common-components"))
        if self.cli_only:
            required.update(("cli-linux", "cli-hosted"))
        if self.cli:
            required.add("cli-build")
        if self.packages:
            required.add("cli-packages")
        for system in self.native:
            required.add("native-" + system)
        if "linux" in self.native:
            required.update(("native-linux-offline-unix", "native-linux-arm64",
                             "linux-bwrap-resources", "linux-arm64-trace"))
        if "windows" in self.native:
            required.update(WINDOWS_PSEC)
        for name, systems in (("java", self.java), ("python", self.python)):
            if systems:
                required.add(name + "-binding")
            if "linux" in systems:
                required.add(name + "-linux-qemu")
        outputs = {
            "mode": self.mode, "required": sorted(required),
            "common_components": bool(self.common), "cli_only": self.cli_only,
            "cli_build": bool(self.cli), "cli_packages": self.packages,
            "java_binding": bool(self.java), "python_binding": bool(self.python),
            "artifact_catalog_changed": self.catalog, "release_metadata_changed": self.metadata,
            **{system + "_sandbox": system in self.native for system in ALL},
            "common_matrix": {"include": matrices.hosts(self.common, self.java | self.python)},
            "java_matrix": {"include": matrices.bindings(self.java)},
            "python_version": matrices.CI_PYTHON_VERSION,
            "python_matrix": {"include": matrices.python_bindings(self.python)},
            "cli_matrix": {"include": matrices.builds(self.cli)},
        }
        # A missing host can disappear from the jobs API without changing its
        # matrix job's aggregate result or the common helper selection.
        selected = {key: value for key, value in outputs.items()
                    if key.endswith("_matrix") or key == "required"}
        outputs["matrix_digest"] = hashlib.sha256(
            json.dumps(selected, sort_keys=True).encode()
        ).hexdigest()
        return outputs


def instructions(path):
    return path.rsplit("/", 1)[-1] == "AGENTS.md"


def pull_request(paths):
    plan = Plan()
    cli = other = False
    for path in paths:
        if instructions(path):
            plan.reasons.add("Contributor instructions")
            continue
        if any(fnmatchcase(path, pattern) for pattern in PACKAGING):
            plan.packages = True
            plan.reasons.add("Distribution inputs")
        if path == CATALOG:
            plan.catalog = True
            plan.reasons.add("Artifact catalog")
            continue
        if path in (".github/release.yml", ".github/workflows/labeler.yml"):
            plan.metadata = True
            plan.reasons.add("Release notes or label rules")
            continue
        if path in (".github/workflows/jvm-release.yml", ".github/workflows/python-release.yml"):
            plan.metadata = True
        if path in PROJECT_NOTES:
            plan.reasons.add("Project documentation")
            continue
        if path in GUIDES or path.startswith(("specs/", "ci/api/", "ci/bindings/")):
            other = True
            plan.full("shared", "API contracts, examples or cross-language checks")
            continue
        if path.startswith("crates/cageforge-cli/"):
            cli = True
            plan.reasons.add("CLI")
            if path == "crates/cageforge-cli/Cargo.toml":
                plan.cli.update(ALL)
            continue
        other = True
        root, _, rest = path.partition("/")
        package, _, file = rest.partition("/") if root == "crates" else ("", "", "")
        if package in NATIVE:
            plan.native.add(NATIVE[package])
            plan.java.add(NATIVE[package])
            plan.python.add(NATIVE[package])
            plan.reasons.add(package)
        elif package in SHARED and file == "README.md":
            plan.full("shared", "Shared Rust examples and doctests")
        elif path.startswith("crates/bindings/cageforge-java/") or path == ".github/workflows/jvm-release.yml":
            plan.java.update(ALL)
            plan.common.update(ALL)
            if path.startswith("crates/"):
                plan.native.update(ALL)
            plan.reasons.add("JVM consumer")
        elif path.startswith("crates/bindings/cageforge-python/") or path == ".github/workflows/python-release.yml":
            plan.python.update(ALL)
            plan.common.update(ALL)
            plan.reasons.add("Python consumer")
        elif path == ".github/workflows/native-linux-vm.yml":
            plan.native.add("linux")
            plan.reasons.add("Linux VM")
        else:
            plan.full("shared", "Shared workspace or CI input" if package in SHARED or
                      path.startswith(("ci/", ".github/", "Cargo.", ".cargo/", "rust-toolchain"))
                      else "Unclassified input")
            if path == ".github/workflows/release.yml":
                plan.metadata = True
    if cli and other:
        plan.native.update(ALL)
        plan.reasons.add("CLI mixed with implementation changes")
    elif cli:
        plan.cli_only = True
        plan.mode = "cli-only"
    if not paths:
        plan.full("shared", "Empty comparison")
    plan.common.update(plan.native)
    plan.cli.update(plan.native)
    if plan.mode == "default":
        plan.mode = "native" if plan.native else "components" if plan.common else "metadata"
    return plan


def changed_paths(base, head, pr):
    # Never lose the old side of a rename or split a filename at a newline.
    diff = [f"{base}...{head}"] if pr else [base, head]
    data = subprocess.check_output(["git", "diff", "--no-renames", "--name-only", "-z", *diff, "--"])
    return {os.fsdecode(name) for name in data.split(b"\0") if name}


def select(env):
    event = env["EVENT_NAME"]
    branch = env.get("PR_BRANCH", "")
    base, head = env.get("BASE_SHA", ""), env.get("HEAD_SHA", "")
    pr = event == "pull_request"
    main = event == "push" and env["GITHUB_REF"] == "refs/heads/main"
    scope = env.get("MANUAL_SCOPE") or "auto"
    manual = env.get("MANUAL_SANDBOX") or "none"
    if scope not in ("auto", "default", "python", "full") or manual not in ALL | {"none", "all"}:
        raise ValueError("Invalid manual scope or sandbox")
    labels = json.loads(env.get("PR_LABELS") or "[]") or []
    forced = {s for s in ALL if "sandbox-" + s in labels}
    if manual != "none":
        forced.update(ALL if manual == "all" else {manual})
    plan = Plan()
    if env.get("FORCE_FULL") == "true" or scope == "full":
        plan.full("full", "Release or explicit full validation")
        return plan
    if event == "workflow_dispatch":
        plan.common.update(ALL)
        plan.reasons.add("Manual workspace validation")
        if scope == "python":
            plan.python.update(ALL)
            plan.reasons.add("Test both Python wheels on each host")
    elif not (main or pr) or not base.strip("0") or not head:
        plan.full("full", "No reliable base or explicit workflow call")
        plan.packages = pr
    else:
        try:
            paths = changed_paths(base, head, pr)
        except subprocess.CalledProcessError:
            if pr:
                raise  # An unavailable PR diff cannot safely validate proposed catalog edits.
            plan.full("main", "Previous revision unavailable")
            return plan
        sync = pr and branch.startswith("rc/v")
        if (not forced and (main or (sync and env.get("SAME_REPO_MAIN_PR") == "true"))
                and paths == {"Cargo.lock", "Cargo.toml"}
                and reuse.lookup(reuse.published_version, base, head, env.get("GITHUB_SHA", ""), branch)):
            return Plan(mode="release-sync", reasons={"Published release already passed full CI"})
        if main:
            if paths and not forced and all(map(instructions, paths)):
                return pull_request(paths)
            if paths == {CATALOG}:
                return Plan(mode="artifact-catalog", catalog=True, reasons={"Validate artifact catalog"})
            plan.catalog = CATALOG in paths
            trusted = paths and not any(p.startswith(("ci/", ".github/")) or
                                        p in (".gitattributes", ".gitmodules") for p in paths)
            if trusted and not forced and env.get("GH_TOKEN"):
                run = reuse.lookup(reuse.verified_pr, base, head)
                if run:
                    return Plan(mode="pr-reuse", reasons={f"Verified PR workflow run {run} on the same tree"})
            plan.full("main", "CI inputs changed or no matching successful PR run")
        else:
            plan = pull_request(paths)
            if sync:
                plan.cli_only = False
                plan.full("shared", "Unverified release candidate")
    if forced:
        if plan.mode != "shared":
            plan.mode = "manual"
        plan.native.update(forced)
        plan.cli.update(forced)
        plan.reasons.add("Explicit sandbox selection")
    return plan


def main():
    plan = select(os.environ)
    outputs = plan.outputs()
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        for key, value in outputs.items():
            print(key + "=" + (value if isinstance(value, str) else json.dumps(value)), file=stream)
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as stream:
            print(f"### CI selection · {plan.mode}\n", file=stream)
            print(", ".join(sorted(plan.reasons)), file=stream)
            print("\n| Matrix | Selected targets |\n| --- | --- |", file=stream)
            for key in ("common", "java", "python", "cli"):
                rows = outputs[key + "_matrix"]["include"]
                names = [f"{row['target']} {row['python']}" if 'python' in row else row['target']
                         for row in rows]
                print(f"| {key} | {', '.join(names) or '—'} |", file=stream)
            print("\nRequired jobs including the classifier and any native checks\n", file=stream)
            print(", ".join(outputs["required"]), file=stream)


if __name__ == "__main__":
    main()
