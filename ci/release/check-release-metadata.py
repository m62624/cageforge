# SPDX-License-Identifier: Apache-2.0
"""Validate release notes, workflow artifact handoffs and installer test coverage."""
import subprocess
import sys
import tomllib
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "routing"))
from changes import WINDOWS_PSEC, select
from targets import PYTHON_VERSIONS, TARGETS, bundle_name, resource_name


def load_yaml(path):
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def string_list(value):
    return isinstance(value, list) and all(isinstance(item, str) and item for item in value)


def check_python_wheels(steps):
    binding = Path("crates/bindings/cageforge-python")
    project = tomllib.loads((binding / "pyproject.toml").read_text(encoding="utf-8"))
    cargo = tomllib.loads((binding / "Cargo.toml").read_text(encoding="utf-8"))
    floor = PYTHON_VERSIONS["abi3"]
    if (project["project"]["requires-python"] != ">=" + floor
            or "abi3-py" + floor.replace(".", "") not in cargo["dependencies"]["pyo3"]["features"]):
        raise ValueError("CI, requires-python and the PyO3 abi3 feature must agree")
    for step in steps:
        if step.get("uses", "").startswith("actions/upload-artifact@"):
            break
        if "ci/dist/check-binding-resources.py --wheel-pair" in step.get("run", ""):
            return
    raise ValueError("Verify both Python wheels before uploading them")


def check_caches(workflows):
    for workflow, jobs in workflows.items():
        for name, job in jobs.items():
            for step in job.get("steps", []):
                if not step.get("uses", "").startswith("Swatinem/rust-cache@"):
                    continue
                options = step["with"]
                writer = options["save-if"]
                if writer != "false":
                    main = "github.ref == 'refs/heads/main'"
                    normal = workflow == "ci" and f"{main} && !inputs.ref" in writer
                    warm = (workflow == "warm-cache" and name == "warm" and step.get("id") == "restore"
                            and writer == "${{ " + main + " }}")
                    if not (normal or warm):
                        raise ValueError(f"Unexpected Rust cache writer: {workflow}/{name}")
                if name in ("cli-build", "native", "wheel", "build-local-artifacts"):
                    key = options["shared-key"]
                    if "matrix.runner" not in key or "target" not in key:
                        raise ValueError(f"Missing host or target in Rust cache: {workflow}/{name}")
                if name in WINDOWS_PSEC and ("github.job == 'windows-psec-setup'" not in writer
                                             or "env.FEATURE_MODE" not in options["shared-key"]):
                    raise ValueError("Only the PSEC setup job should save the full PSEC cache")


def check_packages():
    targets = TARGETS
    workflows = {name: load_yaml(f".github/workflows/{name}.yml")["jobs"] for name in
                 ("ci", "cli-packages", "bin-release", "release", "jvm-release", "python-release", "warm-cache")}
    check_caches(workflows)
    ci = workflows["ci"]
    check_python_wheels(workflows["python-release"]["wheel"]["steps"])
    builders = workflows["cli-packages"]
    # CLI, bindings and package builds can overlap only after the selected
    # checks pass. Their results all belong to the same final gate.
    expected = set(ci) - {"ci-pass", "java-binding", "python-binding", "cli-build", "cli-packages",
                          "java-linux-qemu", "python-linux-qemu"}
    for job in ("java-binding", "python-binding", "cli-build", "cli-packages"):
        if set(ci[job]["needs"]) != expected:
            raise ValueError(f"{job} must depend directly on the native and common checks")
    if (ci["cli-packages"]["uses"] != "./.github/workflows/cli-packages.yml"
            or ci["cli-packages"]["with"]["ref"] != "${{ inputs.ref || github.sha }}"
            or ci["cli-packages"]["with"]["tag"] != "${{ inputs.release_tag || '' }}"):
        raise ValueError("Package the same revision as CI")
    for job in ("jvm", "python"):
        binding = builders[job]
        if (binding["needs"] != "build-local-artifacts" or binding["if"] != "inputs.tag != ''"
                or binding["uses"] != f"./.github/workflows/{job}-release.yml"
                or binding["with"] != {"ref": "${{ inputs.ref }}"}):
            raise ValueError(f"{job} must consume the candidate helper bundles")
        for child in workflows[job + "-release"].values():
            checkout, = (s for s in child["steps"] if s.get("uses", "").startswith("actions/checkout@"))
            if checkout["with"]["ref"] != "${{ inputs.ref }}":
                raise ValueError(f"Wrong revision in {job}")
    for language in ("java", "python"):
        if set(ci[language + "-linux-qemu"]["needs"]) != {"changes", language + "-binding"}:
            raise ValueError(f"Missing Linux consumer dependency for {language}")

    dry_run, = (step for step in builders["verify-packages"]["steps"]
                if "cargo publish --workspace --dry-run --locked" in step.get("run", ""))
    if dry_run.get("if") != "inputs.tag != ''" or dry_run.get("continue-on-error"):
        raise ValueError("Cargo publication checks must block the full release")
    for job in ("changes", "ci-pass"):
        if not any(s.get("env", {}).get("RELEASE_TAG") == "${{ inputs.release_tag }}"
                   for s in ci[job]["steps"]):
            raise ValueError(f"Release selection missing from {job}")

    # A download must select the files produced for that exact target.
    def artifacts(job, action):
        for step in job.get("steps", []):
            if step.get("uses", "").startswith(f"actions/{action}-artifact@"):
                inputs = step["with"]
                yield inputs.get("name", inputs.get("pattern"))

    def matrix(job):
        return job["strategy"]["matrix"]["include"]

    uploaded = set(artifacts(builders["build-local-artifacts"], "upload"))
    if bundle_name("${{ matrix.targets[0] }}") not in uploaded:
        raise ValueError("Missing per-target helper upload")
    windows = [t for t, (system, _) in targets.items() if system == "windows"]
    if sorted(row["target"] for row in matrix(builders["verify-windows"])) != sorted(windows):
        raise ValueError("Windows installation tests must cover both MSI targets")
    full = select({"EVENT_NAME": "workflow_call", "FORCE_FULL": "true"}).outputs()
    for job, key in [("cli-build", "cli"), ("cli-hosted", "cli_hosted"), ("common-components", "common"),
                     ("java-binding", "java"), ("python-binding", "python")]:
        output = key + "_matrix"
        if (ci[job]["strategy"]["matrix"] != "${{ fromJSON(needs.changes.outputs." + output + ") }}"
                or ci["changes"]["outputs"].get(output) != "${{ steps.classify.outputs." + output + " }}"):
            raise ValueError(f"{job} must consume the generated {output}")
    if set(ci["ci-pass"]["needs"]) != ci.keys() - {"ci-pass"}:
        raise ValueError("Every job must report to CI passed")
    windows = ci["native-windows"]
    for name in WINDOWS_PSEC:
        part = ci[name]
        if (part["needs"] != "changes" or part["if"] != windows["if"]
                or part["runs-on"] != "windows-11-arm" or part["env"]["WINDOWS_SUITE"] != "psec"
                or part["env"]["FEATURE_MODE"] != "all-features"):
            raise ValueError(f"{name} must run independently on Windows 11 ARM64 with all features")
    for job in ("java-binding", "python-binding", "cli-build", "cli-packages"):
        for name in ("native-windows", *WINDOWS_PSEC):
            if name not in ci[job]["needs"] or f"needs.{name}.result == 'success'" not in ci[job]["if"]:
                raise ValueError(f"{job} must wait for {name} and require success when Windows is selected")
        for status in ("failure", "cancelled", "abandoned"):
            if f"!contains(needs.*.result, '{status}')" not in ci[job]["if"]:
                raise ValueError(f"{job} must stop after a dependency reports {status}")
    if set(full["required"]) != ci.keys() - {"ci-pass", "cli-packages", "cli-linux", "cli-hosted", "coverage-portable"}:
        raise ValueError("Required release jobs missing from CI")
    cli = ci["cli-build"]
    download, = (step for step in cli["steps"] if step.get("uses", "").startswith("actions/download-artifact@"))
    stage, build = (step for step in cli["steps"] if "prepare-native-helpers.py" in step.get("run", ""))
    if (download["with"]["name"] != "ci-helpers-${{ matrix.helper_host }}"
            or download["if"] != "matrix.helper_host != ''" or stage["if"] != download["if"]
            or '--stage "target/native-helpers/helpers-${{ matrix.target }}"' not in stage["run"]
            or build["if"] != "matrix.helper_host == ''" or "--builder" not in build["run"]):
        raise ValueError("Stage only the expected helper bundle or build the matching target")

    shared = "ci-helpers-${{ matrix.target }}"
    if shared not in artifacts(ci["common-components"], "upload"):
        raise ValueError("Missing tested host helper bundle")
    for name in ("python", "java"):
        checks = ci[name + "-binding"]
        if ("common-components" not in checks["needs"] or shared not in artifacts(checks, "download")
                or "workspace" not in checks["needs"]):
            raise ValueError(f"Missing verified host resources for {name}")
    if sorted(row["target"] for row in full["cli_matrix"]["include"]) != sorted(targets):
        raise ValueError("CLI builds and helper targets differ")
    for workflow, job, key in [("jvm-release", "native", "rust_target"),
                               ("python-release", "wheel", "target")]:
        binding = workflows[workflow][job]
        matrix_target = "${{ matrix." + key + " }}"
        expected = bundle_name(matrix_target)
        if expected not in artifacts(binding, "download"):
            raise ValueError(f"{workflow} must download {expected}")
        rows = matrix(binding)
        if sorted(row[key] for row in rows) != sorted(targets):
            raise ValueError(f"Incomplete helper coverage in {workflow}")
        for row in rows:
            target = row[key]
            if row["resource"] != resource_name(target):
                raise ValueError(f"Wrong resource for {target}: {row['resource']}")

        # A second staging path can silently change bytes after verification.
        language = "java" if workflow == "jvm-release" else "python"
        command = f"python3 ci/dist/stage_binding.py {language}"
        if not any(step.get("run", "").partition(">>")[0].strip() == command
                   for step in ci[language + "-binding"]["steps"]):
            raise ValueError(f"Use the shared {language} stager in CI")
        steps = binding["steps"]
        upload = next(i for i, step in enumerate(steps)
                      if step.get("uses", "").startswith("actions/upload-artifact@"))
        staging = f'{command} --target "{matrix_target}" --helpers helpers'
        if not any(step.get("run", "").partition(">>")[0].strip() == staging for step in steps[:upload]):
            raise ValueError(f"Use the shared {language} stager before upload in {workflow}")
        if language == "java" and steps[upload]["with"]["path"] != "crates/bindings/cageforge-java/jvm/build/native":
            raise ValueError("Upload the JVM resources prepared by the shared binding stager")

    for job in [builders["build-global-artifacts"], builders["verify-packages"],
                workflows["release"]["publish-crates"]]:
        if "helpers-*" not in artifacts(job, "download"):
            raise ValueError("Release stage missing helper bundles")
    registry, = artifacts(builders["verify-packages"], "upload")
    for job in [builders["verify-consumer"], workflows["release"]["publish-crates"]]:
        if registry not in artifacts(job, "download"):
            raise ValueError(f"Missing tested registry {registry}")


check_packages()
changelog = load_yaml(".github/release.yml")["changelog"]
categories = changelog["categories"]
if not isinstance(categories, list) or not categories:
    raise ValueError("Expected at least one release-note category")
for category in categories:
    if not isinstance(category.get("title"), str) or not category["title"].strip():
        raise ValueError("Each release-note category needs a title")
    if not string_list(category.get("labels")) or not category["labels"]:
        raise ValueError(f"Expected a list of labels for {category['title']}")
for key, values in changelog.get("exclude", {}).items():
    if key not in {"authors", "labels"} or not string_list(values):
        raise ValueError(f"Invalid changelog exclusion: {key}")

workflow = load_yaml(".github/workflows/labeler.yml")
for job in workflow["jobs"].values():
    for step in job.get("steps", []):
        if step.get("uses", "").startswith("actions/github-script@"):
            script = step["with"]["script"]
            subprocess.run(["node", "--check"], input=f"async function run() {{\n{script}\n}}",
                           text=True, check=True)
