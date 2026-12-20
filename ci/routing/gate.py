# SPDX-License-Identifier: Apache-2.0
"""CI passed must account for every scheduled job, including unexpected skips."""
import json
import os


def verify(required, results):
    if "changes" not in required:
        raise ValueError("Missing CI plan")
    failed = {job for job in required if results.get(job) != "success"}
    failed.update(job for job, result in results.items() if result not in ("success", "skipped"))
    if failed:
        raise ValueError(f"Missing or unsuccessful CI jobs: {sorted(failed)}")


def check_jobs(required, needs):
    verify(required, {job: data["result"] for job, data in needs.items()})
    if "cli-packages" in required:
        for suite in ("windows", "consumer"):
            if needs["cli-packages"]["outputs"].get(suite) != "success":
                raise ValueError(f"Missing package verification: {suite}")


if __name__ == "__main__":
    check_jobs(json.loads(os.environ["REQUIRED"]), json.loads(os.environ["NEEDS"]))
    print("All selected checks passed.")
