# SPDX-License-Identifier: Apache-2.0
"""Validate the generated release notes and parse Labeler scripts without running them."""
import subprocess
from pathlib import Path

import yaml


def load_yaml(path):
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def string_list(value):
    return isinstance(value, list) and all(isinstance(item, str) and item for item in value)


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
