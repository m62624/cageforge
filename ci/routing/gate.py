# SPDX-License-Identifier: Apache-2.0
"""CI passed must account for every scheduled job, including unexpected skips."""
import json
import os

import changes
import matrices


def verify(required, results):
    required = set(required)
    if "changes" not in required:
        raise ValueError("Missing CI plan")
    problems = {}
    for job in sorted(required.union(results)):
        result = results.get(job) or "missing"
        if result == "success" or (result == "skipped" and job not in required):
            continue
        problems.setdefault(result, []).append(job)
    if problems:
        # Report the unsuccessful jobs before the checks that could not run.
        lines = ["CI checks did not pass."]
        for result in sorted(problems, key=lambda status: status == "skipped"):
            lines.append(f"  {result:<10} {', '.join(problems[result])}")
        raise ValueError("\n".join(lines))


def verify_selection(required, outputs):
    """Check the plan itself before matching reports to the selected runners.

    GitHub reports one result per matrix job, including a reduced matrix.
    Reconstruct expected rows and prerequisites using the same target catalog.
    """
    def flag(key):
        if outputs.get(key) not in ("true", "false"):
            raise ValueError(f"Missing or invalid CI selection: {key}")
        return outputs[key] == "true"

    def systems(name):
        try:
            rows = json.loads(outputs[name + "_matrix"])["include"]
            if name == "cli":
                return {matrices.TARGETS[row["target"]][0] for row in rows}
            return {row["target"].lower() for row in rows}
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ValueError(f"Invalid CI matrix: {name}") from error

    plan = changes.Plan(
        native={system for system in changes.ALL if flag(system + "_sandbox")},
        common=systems("common"), java=systems("java"), python=systems("python"),
        cli=systems("cli"), cli_only=flag("cli_only"), packages=flag("cli_packages"),
    )
    if not (plan.java | plan.python) <= plan.common:
        raise ValueError("Missing common helper build for selected bindings")
    expected = plan.outputs()
    for name in ("common", "java", "python", "cli", "cli_hosted"):
        key = name + "_matrix"
        if json.loads(outputs.get(key, "null")) != expected[key]:
            raise ValueError(f"Incomplete or inconsistent CI matrix: {name}")
    for key in ("common_components", "java_binding", "python_binding", "cli_build"):
        if flag(key) != expected[key]:
            raise ValueError(f"Inconsistent CI selection: {key}")
    if sorted(required) != expected["required"]:
        raise ValueError(f"Expected required jobs {expected['required']}, got {required}")
    if outputs.get("matrix_digest") != expected["matrix_digest"]:
        raise ValueError("CI matrix differs from the classified selection")


def check_jobs(required, needs, release_tag=""):
    verify(required, {job: data.get("result") for job, data in needs.items()})
    outputs = needs["changes"].get("outputs", {})
    if outputs.get("boundaries") != "success":
        raise ValueError("Missing successful crate boundary checks in changes")
    verify_selection(required, outputs)
    suites = ["windows", "consumer"]
    if release_tag:
        release = changes.Plan(packages=True)
        release.full("full", "Release validation")
        if outputs["matrix_digest"] != release.outputs()["matrix_digest"]:
            raise ValueError("Release requires full CI and all package checks")
        suites.extend(("jvm", "python"))
    if "cli-packages" in required:
        for suite in suites:
            if needs["cli-packages"].get("outputs", {}).get(suite) != "success":
                raise ValueError(f"Missing package verification: {suite}")


if __name__ == "__main__":
    required = json.loads(os.environ["REQUIRED"])
    needs = json.loads(os.environ["NEEDS"])
    try:
        check_jobs(required, needs, os.getenv("RELEASE_TAG"))
    except ValueError as error:
        raise SystemExit(str(error)) from None
    print("All selected checks passed.")
