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


def check_packages():
    targets = TARGETS
    workflows = {name: load_yaml(f".github/workflows/{name}.yml")["jobs"] for name in
                 ("ci", "cli-packages", "bin-release", "release", "jvm-release", "python-release")}
    ci = workflows["ci"]
    check_python_wheels(workflows["python-release"]["wheel"]["steps"])
    builders = workflows["cli-packages"]
    if (ci["cli-packages"]["uses"] != workflows["bin-release"]["packages"]["uses"]
            or set(ci["cli-packages"]["needs"]) != set(ci["cli-build"]["needs"])
            or "cli-packages" not in ci["ci-pass"]["needs"]):
        raise ValueError("Installer checks must follow the same tests as CLI builds and gate CI")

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
    for job, key in [("cli-build", "cli"), ("common-components", "common"),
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
