# SPDX-License-Identifier: Apache-2.0
"""CI passed must account for every scheduled job, including unexpected skips."""
import json
import os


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


def check_jobs(required, needs):
    verify(required, {job: data.get("result") for job, data in needs.items()})
    if "cli-packages" in required:
        for suite in ("windows", "consumer"):
            if needs["cli-packages"]["outputs"].get(suite) != "success":
                raise ValueError(f"Missing package verification: {suite}")


if __name__ == "__main__":
    required = json.loads(os.environ["REQUIRED"])
    needs = json.loads(os.environ["NEEDS"])
    try:
        check_jobs(required, needs)
    except ValueError as error:
        raise SystemExit(str(error)) from None
    print("All selected checks passed.")
