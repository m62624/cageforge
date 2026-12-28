# SPDX-License-Identifier: Apache-2.0
"""Exercise release jobs and CI selection with disposable Git repositories."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

import registry_inputs

ROOT = Path(__file__).resolve().parents[2]
JOBS = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())["jobs"]
LANES = {"common_components", "linux_sandbox", "windows_sandbox", "macos_sandbox",
         "java_binding", "python_binding", "cli_build"}


def step(job, name):
    return next(s["run"] for s in JOBS[job]["steps"] if s.get("name") == name)


class ReleaseSync(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.repo = self.root / "work"
        self.repo.mkdir()
        self.output = self.root / "outputs"
        self.env = dict(os.environ, GITHUB_REPOSITORY="fixture/repo", GITHUB_OUTPUT=str(self.output),
                        GITHUB_STEP_SUMMARY="",
                        PATH=f"{self.root}:{os.environ['PATH']}", RC_BRANCH="rc/v1.1.0",
                        VERSION="1.1.0", TAG="v1.1.0", GITHUB_REF_NAME="pin/v1.1.0",
                        BASE_BRANCH="main", GH_TOKEN="fixture")
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Fixture")
        self.git("config", "commit.gpgsign", "false")
        self.git("init", "--bare", "-q", str(self.root / "remote"))
        self.git("remote", "add", "origin", str(self.root / "remote"))
        (self.repo / "ci/release").mkdir(parents=True)
        shutil.copy(ROOT / "ci/release/release-sync.py", self.repo / "ci/release")
        (self.repo / "Cargo.toml").write_text(
            '[workspace.package]\nversion = "1.0.0"\n[workspace.dependencies]\n'
            'core = { path = "core", version = "1.0.0" }\nexternal = "1.0.0"\n')
        (self.repo / "Cargo.lock").write_text(
            'version = 4\n[[package]]\nname = "core"\nversion = "1.0.0"\n'
            '[[package]]\nname = "external"\nversion = "1.0.0"\nsource = "registry+fixture"\n')
        self.base = self.commit("main")
        self.git("push", "-q", "origin", "main")
        self.git("tag", "pin/v1.1.0")
        self.git("push", "-q", "origin", "refs/tags/pin/v1.1.0")
        # Only the external services and cargo-edit are simulated. Git runs
        # the actual checkout, tag, branch update and squash commands.
        self.stub("cargo", """#!/bin/bash
set -eu
case "$*" in
  'install cargo-edit --locked') ;;
  'set-version --workspace 1.1.0')
    sed -i 's/version = "1.0.0"/version = "1.1.0"/' Cargo.toml
    sed -i '0,/version = "1.0.0"/s//version = "1.1.0"/' Cargo.lock ;;
  *) exit 1 ;;
esac
""")
        self.stub("gh", """#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if args[:2] == ["pr", "list"]:
    print("0")
elif args[:2] == ["pr", "create"]:
    print(json.dumps(args))
elif args[0] == "api":
    print(json.dumps(json.loads(os.environ["API"])[args[1]]))
else:
    sys.exit(1)
""")
        self.shell(step("prepare", "Prepare and push the release candidate branch"))
        self.rc = self.git("rev-parse", "HEAD")
        self.env.update(BASE_SHA=self.base, RC_SHA=self.rc)
        self.assertEqual(self.outputs(), {"base_sha": self.base, "rc_sha": self.rc})
        self.shell(step("tag", "Tag the tested RC commit"))
        self.release = {"draft": False, "published_at": "2026-01-01", "tag_name": "v1.1.0"}
        self.run_info = {"id": 23, "head_sha": self.base, "head_branch": "pin/v1.1.0", "conclusion": None}
        self.job = {"name": JOBS["publish-release"]["name"].replace(
            "${{ needs.prepare.outputs.rc_sha }}", self.rc), "conclusion": "success"}
        self.api = {
            "repos/fixture/repo/releases/tags/v1.1.0": self.release,
            f"repos/fixture/repo/actions/workflows/release.yml/runs?event=push&head_sha={self.base}":
                {"workflow_runs": [self.run_info]},
            "repos/fixture/repo/actions/runs/23/jobs?per_page=100": {"jobs": [self.job]},
        }

    def stub(self, name, source):
        f = self.root / name
        f.write_text(source)
        f.chmod(0o755)

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.repo, env=self.env, text=True).strip()

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def shell(self, command, **env):
        self.output.write_text("")
        result = subprocess.run(["bash", "-euo", "pipefail", "-c", command], cwd=self.repo,
                                env={**self.env, **env}, text=True, capture_output=True)
        if result.returncode:
            self.fail(result.stderr + result.stdout)
        return result.stdout

    def outputs(self):
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines())

    def plan(self):
        self.shell(step("sync", "Compare the published candidate with the current main branch"))
        return self.outputs()

    def route(self, base, head, *, push=False, merge=None, fast=False, **extra):
        args = dict(EVENT_NAME="push" if push else "pull_request",
                    GITHUB_REF="refs/heads/main" if push else "refs/pull/1/merge",
                    GITHUB_SHA=merge or head, BASE_SHA=base, HEAD_SHA=head, FORCE_FULL="false",
                    PR_BRANCH="" if push else "rc/v1.1.0", SAME_REPO_MAIN_PR="true",
                    MANUAL_SANDBOX="none", PR_LABELS="", API=json.dumps(self.api))
        self.shell(f'python3 "{ROOT}/ci/routing/changes.py"', **{**args, **extra})
        result = self.outputs()
        self.assertEqual(result["mode"] == "release-sync", fast, result)
        self.assertEqual({k for k in LANES if result[k] == "true"}, set() if fast else LANES)
        self.assertEqual(result["cli_only"], "false")

    def test_unchanged_base_reuses_publication_before_and_after_squash(self):
        self.assertEqual(self.plan(), {"mode": "reuse", "main": self.base})
        args = json.loads(self.shell(step("sync", "Open the RC-to-main sync PR")))
        self.assertEqual(args[2:6], ["--head", "rc/v1.1.0", "--base", "main"])
        self.git("switch", "-q", "main")
        merge = self.git("commit-tree", f"{self.rc}^{{tree}}", "-p", self.base, "-p", self.rc,
                         "-m", "test merge")
        self.route(self.base, self.rc, merge=merge, fast=True)
        self.git("merge", "--squash", self.rc)
        squash = self.commit("manual squash")
        self.assertNotEqual(squash, self.rc)
        self.run_info["conclusion"] = "success"
        self.route(self.base, squash, push=True, fast=True)

    def test_main_advanced_preserves_work_and_requires_full_ci(self):
        self.git("switch", "-q", "main")
        (self.repo / "change.txt").write_text("merged during release")
        head = self.commit("parallel PR")
        self.git("push", "-q", "origin", "main")
        self.git("switch", "-q", "--detach", self.rc)
        self.assertEqual(self.plan(), {"mode": "refresh", "main": head})
        self.shell(step("sync", "Apply the release version to the newer base"), MAIN_SHA=head)
        refreshed = self.git("rev-parse", "origin/rc/v1.1.0")
        self.assertEqual(self.git("rev-parse", f"{refreshed}^"), head)
        self.assertEqual(self.git("rev-parse", "v1.1.0^{commit}"), self.rc)
        self.assertEqual(self.git("show", f"{refreshed}:change.txt"), "merged during release")
        self.assertEqual(self.git("diff", "--name-only", head, refreshed), "Cargo.lock\nCargo.toml")
        self.shell(step("sync", "Apply the release version to the newer base"), MAIN_SHA=head)
        self.assertEqual(self.git("rev-parse", "origin/rc/v1.1.0"), refreshed)
        self.route(head, refreshed)
        self.route(head, refreshed, push=True)
        self.route(self.base, self.rc, merge=refreshed)

    def test_parallel_update_to_the_pr_branch_is_never_overwritten(self):
        self.git("switch", "-q", "main")
        (self.repo / "new.txt").write_text("new base")
        main = self.commit("parallel PR")
        self.git("push", "-q", "origin", "main")
        self.git("switch", "-q", "--detach", self.rc)
        (self.repo / "review.txt").write_text("preserve")
        other = self.commit("review change")
        self.git("push", "-q", "origin", "HEAD:refs/heads/rc/v1.1.0")
        result = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", step("sync", "Apply the release version to the newer base")],
            cwd=self.repo, env={**self.env, "MAIN_SHA": main}, capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.git("ls-remote", "origin", "refs/heads/rc/v1.1.0").split()[0], other)

    def test_stale_release_never_downgrades_main(self):
        self.git("update-ref", "refs/remotes/origin/main", self.rc)
        self.assertEqual(self.plan()["mode"], "skip")
        manifest = self.repo / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace("1.1.0", "1.10.0"))
        self.git("update-ref", "refs/remotes/origin/main", self.commit("newer version"))
        self.assertEqual(self.plan()["mode"], "skip")

    def test_rejects_unpublished_or_mismatched_evidence(self):
        for item, field, bad in [
            (self.release, "draft", True), (self.job, "conclusion", "failure"),
            (self.job, "name", f"Publish completed GitHub release ({self.base})"),
            (self.run_info, "head_branch", "main"), (self.run_info, "head_sha", self.rc),
            (self.run_info, "conclusion", "cancelled"),
        ]:
            with self.subTest(field=field):
                original = item[field]
                item[field] = bad
                self.route(self.base, self.rc)
                item[field] = original
        self.route(self.base, self.rc, API="{}")

    def test_full_manual_and_fork_checks_cannot_be_skipped(self):
        self.route(self.base, self.rc, FORCE_FULL="true")
        self.route(self.base, self.rc, PR_LABELS='["sandbox-linux"]')
        self.route(self.base, self.rc, SAME_REPO_MAIN_PR="false")
        self.route(self.base, self.rc, PR_BRANCH="another-branch")
        self.route(self.base, self.rc, PR_BRANCH="rc/v1.1.1")
        self.git("tag", "-d", "v1.1.0")
        self.route(self.base, self.rc)

    def test_extra_changes_never_reuse_a_green_release(self):
        for filename, line in [("Cargo.toml", 'other = "1"\n'),
                               ("Cargo.lock", 'checksum = "changed"\n'),
                               ("extra.txt", "not a version\n")]:
            with self.subTest(filename=filename):
                self.git("switch", "-q", "--detach", self.rc)
                with (self.repo / filename).open("a") as stream:
                    stream.write(line)
                self.git("add", ".")
                self.git("commit", "--amend", "--no-edit", "-q")
                new = self.git("rev-parse", "HEAD")
                self.git("tag", "-f", "v1.1.0", new)
                self.job["name"] = f"Publish completed GitHub release ({new})"
                self.route(self.base, new)

    def test_retry_keeps_the_tagged_candidate(self):
        self.git("switch", "-q", "--detach", self.base)
        self.shell(step("prepare", "Prepare and push the release candidate branch"),
                   GIT_AUTHOR_DATE="2001-01-01T00:00:00Z")
        self.assertEqual(self.outputs()["rc_sha"], self.rc)
        self.shell(step("tag", "Tag the tested RC commit"))
        self.assertEqual(self.git("rev-parse", "v1.1.0^{commit}"), self.rc)

    def test_tag_rejects_missing_evidence_or_wrong_revision(self):
        script = step("tag", "Check the tested commit and the planned version")
        plan = json.dumps({"announcement_tag": self.env["TAG"]})
        self.shell(script, TESTED_SHA=self.rc, PLAN=plan)
        for sha, data in ((self.base, plan), ("", plan), (self.rc, ""),
                          (self.rc, '{"announcement_tag":"v1.2.0"}')):
            with self.subTest(sha=sha, data=data):
                result = subprocess.run(["bash", "-c", script], cwd=self.repo,
                                        env=dict(self.env, TESTED_SHA=sha, PLAN=data))
                self.assertNotEqual(result.returncode, 0)

    def test_workflow_pins_validation_and_waits_for_publication(self):
        ref = "${{ needs.prepare.outputs.rc_sha }}"
        self.assertEqual(JOBS["tests"]["with"], {
            "ref": ref, "full": True, "release_tag": "${{ needs.prepare.outputs.tag }}",
        })
        self.assertEqual(JOBS["tag"]["steps"][0]["with"]["ref"], ref)
        self.assertEqual(JOBS["sync"]["needs"], ["prepare", "publish-release"])
        self.assertIn("publish-crates", JOBS["publish-release"]["needs"])
        self.assertIn("publish-python", JOBS["publish-release"]["needs"])
        self.assertIn("publish-jvm", JOBS["publish-release"]["needs"])


class Publication(unittest.TestCase):
    def test_release_has_one_barrier_and_three_independent_publishers(self):
        registries = {"publish-crates", "publish-jvm", "publish-python"}
        # Default job conditions require success. An always() here could
        # bypass a failed check or start publication after cancellation.
        for name, expected in {
            "tests": {"prepare"}, "tag": {"prepare", "tests"},
            "dist": {"prepare", "tests", "tag"}, "ready": {"prepare", "tests", "tag", "dist"},
            **{name: {"prepare", "ready"} for name in registries},
        }.items():
            job = JOBS[name]
            needs = job["needs"]
            self.assertEqual(set(needs if isinstance(needs, list) else [needs]), expected, name)
            self.assertNotIn("if", job, name)
            self.assertNotIn("continue-on-error", job, name)
        for name in ("release-notes", "publish-release"):
            self.assertTrue(registries <= set(JOBS[name]["needs"]))
            self.assertNotIn("if", JOBS[name])

    def test_complete_artifact_set_and_verified_draft(self):
        version = "1.2.3"
        names = ["tested-cargo-registry", "cageforge-python-sdist", "cageforge-java-1.2.3",
                 "cageforge-java-maven-build-1.2.3", "api-evidence-config"]
        for target in registry_inputs.TARGETS:
            names.extend(["helpers-" + target, "cageforge-python-wheel-" + registry_inputs.resource_name(target)])

        def artifact(name, identifier, size=10, expired=False):
            return dict(name=name, id=identifier, size_in_bytes=size, expired=expired)

        items = [artifact(name, i) for i, name in enumerate(names)]
        pages = [{"artifacts": items[:5]}, {"artifacts": items[5:]}]
        registry_inputs.verify(version, pages)
        for name in set(names) - {"api-evidence-config"}:
            missing = [{"artifacts": [item for item in items if item["name"] != name]}]
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                registry_inputs.verify(version, missing)
        for name in ("helpers-unknown", "cageforge-python-wheel-unknown"):
            with self.assertRaises(ValueError):
                registry_inputs.verify(version, [*pages, {"artifacts": [artifact(name, 101)]}])
        with self.assertRaises(ValueError):
            registry_inputs.verify("1.2.4", pages)
        for bad in (artifact(names[0], 100, size=0), artifact(names[0], 100, expired=True)):
            with self.assertRaises(ValueError):
                registry_inputs.verify(version, [{"artifacts": [bad]}, *pages])
            registry_inputs.verify(version, [*pages, {"artifacts": [artifact(names[0], 101), bad]}])

        # Exercise the actual gate with a local stand-in for the artifact API.
        command = step("ready", "Require the verified draft and complete package inventory")
        env = dict(os.environ, VERSION=version, GITHUB_REPOSITORY="owner/repo", GITHUB_RUN_ID="1",
                   INVENTORY=json.dumps(pages))
        stub = 'gh() { printf "%s\\n" "$INVENTORY"; return "$STATUS"; }\n'
        for draft, status in [("success", "0"), ("", "0"), ("skipped", "0"), ("failure", "0"),
                              ("cancelled", "0"), ("success", "1")]:
            with self.subTest(draft=draft, status=status):
                result = subprocess.run(["bash", "-c", stub + command], cwd=ROOT,
                                        env=dict(env, DRAFT=draft, STATUS=status))
                self.assertEqual(result.returncode == 0, draft == "success" and status == "0")


if __name__ == "__main__":
    unittest.main()
