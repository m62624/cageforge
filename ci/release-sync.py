# SPDX-License-Identifier: Apache-2.0
"""Check the published candidate against a version-sync PR or its squash merge."""

import json
import os
import re
import subprocess
import sys
import tomllib


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def api(path):
    repo = os.environ["GITHUB_REPOSITORY"]
    return json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{repo}/{path}"], timeout=20,
    ))


def version_key(version):
    """Compare Cargo versions including numeric prerelease identifiers."""
    core, _, suffix = version.partition("-")
    if not re.fullmatch(r"\d+\.\d+\.\d+", core):
        raise ValueError("expected a workspace release version")
    parts = tuple((0, int(p)) if p.isdigit() else (1, p) for p in suffix.split("."))
    return tuple(map(int, core.split("."))), not suffix, parts


def read_toml(commit, path):
    return tomllib.loads(git("show", f"{commit}:{path}"))


def workspace_version(commit):
    return read_toml(commit, "Cargo.toml")["workspace"]["package"]["version"]


def sync_plan(base, candidate, main, version):
    if (git("show", "-s", "--format=%P", candidate) != base
            or workspace_version(candidate) != version
            or git("rev-parse", f"refs/tags/v{version}^{{commit}}") != candidate):
        raise ValueError("release tag, candidate and source do not agree")
    if version_key(workspace_version(main)) >= version_key(version):
        return "skip"
    return "reuse" if main == base else "refresh"


def only_versions_changed(base, head, version):
    manifest = read_toml(base, "Cargo.toml")
    workspace = manifest["workspace"]
    old = workspace["package"]["version"]
    if version_key(old) >= version_key(version):
        return False
    workspace["package"]["version"] = version
    for dep in workspace["dependencies"].values():
        if isinstance(dep, dict) and "path" in dep and dep.get("version") == old:
            dep["version"] = version
    lock = read_toml(base, "Cargo.lock")
    for package in lock["package"]:
        if "source" not in package and package["version"] == old:
            package["version"] = version
    return manifest == read_toml(head, "Cargo.toml") and lock == read_toml(head, "Cargo.lock")


def published(base, candidate, tag):
    release = api(f"releases/tags/{tag}")
    if release["draft"] or not release["published_at"] or release["tag_name"] != tag:
        return False
    # A tag push starts Release on the original source, not the new RC. The
    # final job records the tested SHA and finishes before sync opens the PR.
    # The enclosing workflow can therefore still be in progress here.
    runs = api(f"actions/workflows/release.yml/runs?event=push&head_sha={base}")["workflow_runs"]
    for run in runs:
        if (run["head_branch"] != f"pin/{tag}" or run["head_sha"] != base
                or run["conclusion"] not in (None, "success")):
            continue
        jobs = api(f"actions/runs/{run['id']}/jobs?per_page=100")["jobs"]
        if any(job["name"] == f"Publish completed GitHub release ({candidate})"
               and job["conclusion"] == "success" for job in jobs):
            return True
    return False


def verified_sync(base, head, merge, branch):
    # Only regular, non-executable manifests may be modified. Also reject
    # extra paths, renames, symlinks, additions and removals.
    changes = git("diff", "--raw", "--no-renames", base, head).splitlines()
    if [line.split("\t")[-1] for line in changes] != ["Cargo.lock", "Cargo.toml"]:
        return False
    if any(not line.startswith(":100644 100644 ") for line in changes):
        return False
    if not merge or git("show", "-s", "--format=%P", head) != base:
        return False
    version = workspace_version(head)
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", version):
        return False
    tag = f"v{version}"
    if branch and (branch != f"rc/{tag}" or git("rev-parse", "origin/main") != base):
        return False
    candidate = git("rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")
    if branch and head != candidate:
        return False
    if git("show", "-s", "--format=%P", candidate) != base:
        return False
    tree = git("rev-parse", f"{candidate}^{{tree}}")
    if any(git("rev-parse", f"{ref}^{{tree}}") != tree for ref in (head, merge)):
        return False
    return only_versions_changed(base, head, version) and published(base, candidate, tag)


if __name__ == "__main__":
    if sys.argv[1] == "plan":
        print(sync_plan(*sys.argv[2:]))
    elif sys.argv[1] == "verify":
        try:
            verified = verified_sync(*sys.argv[2:])
        except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
            print(f"Release evidence unavailable ({type(exc).__name__}). Using full CI.")
            verified = False
        sys.exit(0 if verified else 1)
    else:
        sys.exit("expected plan or verify")
