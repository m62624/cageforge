# SPDX-License-Identifier: Apache-2.0
"""Validate release notes, workflow artifact handoffs and installer test coverage."""
import runpy
import subprocess
from pathlib import Path

import yaml


def load_yaml(path):
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def string_list(value):
    return isinstance(value, list) and all(isinstance(item, str) and item for item in value)


def check_packages():
    targets = runpy.run_path("ci/dist/prepare-native-helpers.py")["TARGETS"]
    workflows = {name: load_yaml(f".github/workflows/{name}.yml")["jobs"] for name in
                 ("ci", "cli-packages", "bin-release", "release", "jvm-release", "python-release")}
    ci = workflows["ci"]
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
    if "helpers-${{ matrix.targets[0] }}" not in uploaded:
        raise ValueError("Missing per-target helper upload")
    windows = [t for t, (system, _) in targets.items() if system == "windows"]
    if sorted(row["target"] for row in matrix(builders["verify-windows"])) != sorted(windows):
        raise ValueError("Windows installation tests must cover both MSI targets")
    if sorted(row["target"] for row in matrix(ci["cli-build"])) != sorted(targets):
        raise ValueError("CLI builds and helper targets differ")
    for workflow, job, key in [("jvm-release", "native", "rust_target"),
                               ("python-release", "wheel", "target")]:
        binding = workflows[workflow][job]
        expected = "helpers-${{ matrix." + key + " }}"
        if expected not in artifacts(binding, "download"):
            raise ValueError(f"{workflow} must download {expected}")
        rows = matrix(binding)
        if sorted(row[key] for row in rows) != sorted(targets):
            raise ValueError(f"Incomplete helper coverage in {workflow}")
        for row in rows:
            target = row[key]
            system, binaries = targets[target]
            if row["resource"] != system + "-" + target.split("-")[0]:
                raise ValueError(f"Wrong resource for {target}: {row['resource']}")
            if job == "native" and system != "windows" and row["helper"] != binaries[0]:
                raise ValueError(f"Wrong JVM helper for {target}")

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
