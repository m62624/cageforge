# SPDX-License-Identifier: Apache-2.0
"""Require an exact base, PR, tested merge and successful workflow before skipping main CI."""
import json
import os
import re
import subprocess


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def api(path):
    repo = os.environ["GITHUB_REPOSITORY"]
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/{path}"], timeout=20))


def published_version(base, head, merge, branch):
    # Never execute the proposed PR's version verifier with the read token.
    verifier = subprocess.check_output(["git", "show", f"{base}:ci/release/release-sync.py"])
    return subprocess.run(["python3", "-I", "-", "verify", base, head, merge, branch],
                          input=verifier, timeout=90).returncode == 0


def successful_merge_run(repo, pr):
    # GitHub's run.head_sha is the PR head. The tested merge SHA is recorded
    # by the final gate, even when deleting the branch empties run.pull_requests.
    head = pr["head"]["sha"]
    runs = api(f"actions/workflows/ci.yml/runs?event=pull_request&head_sha={head}&per_page=1")
    run, = runs["workflow_runs"]
    if (run["repository"]["full_name"] != repo or run["head_repository"]["full_name"] != repo
            or run["path"] != ".github/workflows/ci.yml" or run["event"] != "pull_request"
            or run["head_sha"] != head or run["head_branch"] != pr["head"]["ref"]
            or run["status"] != "completed" or run["conclusion"] != "success"
            or run["run_attempt"] < 1 or not run["updated_at"] or run["updated_at"] > pr["merged_at"]):
        return None
    # GitHub carries successful rows into a retry. Only accept the complete
    # final snapshot for this run, with a fresh gate on the same commit.
    report = api(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100")
    jobs = report["jobs"]
    if len(jobs) != report["total_count"] or any(
            j["conclusion"] not in ("success", "skipped") for j in jobs):
        return None
    classifier, = (job for job in jobs if job["name"] == "classify changes")
    if classifier["conclusion"] != "success":
        return None
    gate, = (job for job in jobs if job["name"] == "CI passed")
    if gate["conclusion"] != "success":
        return None
    if run["run_attempt"] > 1:
        if (not run["run_started_at"] or not gate["started_at"]
                or gate["started_at"] < run["run_started_at"]
                or any(job["run_id"] != run["id"] or job["head_sha"] != head
                       or job["run_attempt"] != run["run_attempt"] for job in jobs)):
            return None
    # Aggregate green results also occur when a required evidence step is
    # skipped. The gate verifies the selected matrix and its native artifacts.
    evidence, = (s for s in gate["steps"] if s["name"] == "Verify API evidence")
    if evidence["conclusion"] != "success":
        return None
    marker = f"Verify selected jobs ({pr['number']}@"
    step, = (s for s in gate["steps"] if s["name"].startswith(marker))
    sha = step["name"][len(marker):-1]
    if (step["conclusion"] != "success" or step["name"] != marker + sha + ")"
            or not re.fullmatch("[0-9a-f]{40}", sha)):
        return None
    return run["id"], sha


def verified_pr(base, merged):
    parents = git("show", "-s", "--format=%P", merged).split()
    if len(parents) not in (1, 2) or parents[0] != base:
        return None
    repo = os.environ["GITHUB_REPOSITORY"]
    pr, = api(f"commits/{merged}/pulls")
    if (not pr["merged_at"] or pr["merge_commit_sha"] != merged
            or pr["base"]["ref"] != "main" or pr["base"]["sha"] != base
            or pr["base"]["repo"]["full_name"] != repo or pr["head"]["repo"]["full_name"] != repo
            or pr["head"]["ref"].startswith("rc/v")):
        return None
    head = pr["head"]["sha"]
    if len(parents) == 2 and parents[1] != head:
        return None
    evidence = successful_merge_run(repo, pr)
    if not evidence:
        return None
    run_id, tested = evidence
    merge = api(f"git/commits/{tested}")
    tree = git("rev-parse", f"{merged}^{{tree}}")
    if (merge["sha"] != tested or [p["sha"] for p in merge["parents"]] != [base, head]
            or merge["tree"]["sha"] != tree):
        return None
    # The trusted Linux VM launcher downloads head, not refs/pull/N/merge.
    source = api(f"git/commits/{head}")
    return run_id if source["sha"] == head and source["tree"]["sha"] == tree else None


def lookup(check, *args):
    try:
        return check(*args)
    except (AttributeError, KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"CI evidence unavailable ({type(error).__name__}). Running full checks.")
        return None
