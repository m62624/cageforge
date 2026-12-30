# SPDX-License-Identifier: Apache-2.0
"""Use real squash and two-parent commits. Only GitHub's API is simulated."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import changes
import gate
import reuse
import warm_cache


class Reuse(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(tmp.name)
        git = reuse.git
        git("init", "-q", "-b", "main")
        git("config", "user.name", "CI fixture")
        git("config", "user.email", "test@example.org")
        git("config", "commit.gpgsign", "false")
        git("commit", "--allow-empty", "-qm", "base")
        self.base = git("rev-parse", "HEAD")
        git("switch", "-qc", "topic")
        Path("README.md").write_text("proposed")
        git("add", ".")
        git("commit", "-qm", "proposal")
        self.head = git("rev-parse", "HEAD")
        tree = git("rev-parse", "HEAD^{tree}")
        self.tested = git("commit-tree", tree, "-p", self.base, "-p", self.head, "-m", "merge")
        git("switch", "-q", "main")
        git("merge", "--squash", "topic")
        git("commit", "-qm", "squashed")
        self.merged = git("rev-parse", "HEAD")
        self.assertEqual(len({self.tested, self.head, self.merged}), 3)

        repo = {"full_name": "owner/project"}
        self.env = dict(EVENT_NAME="push", GITHUB_REF="refs/heads/main", GH_TOKEN="fixture",
                        BASE_SHA=self.base, HEAD_SHA=self.merged)
        self.enterContext(patch.dict(os.environ, GITHUB_REPOSITORY=repo["full_name"]))
        self.pr = dict(number=7, merged_at="2026-01-01T10:10:00Z", merge_commit_sha=self.merged,
                       head=dict(sha=self.head, ref="topic", repo=repo),
                       base=dict(sha=self.base, ref="main", repo=repo))
        self.run = dict(id=42, head_sha=self.head, head_branch="topic", event="pull_request",
                        repository=repo, head_repository=repo, path=".github/workflows/ci.yml",
                        run_attempt=1, updated_at="2026-01-01T10:00:00Z", pull_requests=[],
                        status="completed", conclusion="success")
        self.step = dict(name=f"Verify selected jobs (7@{self.tested})", conclusion="success")
        self.evidence = dict(name="Verify API evidence", conclusion="success")
        self.jobs = [dict(name="classify changes", conclusion="success"),
                     dict(name="CI passed", conclusion="success", steps=[self.step, self.evidence])]
        self.merge = dict(sha=self.tested, parents=[{"sha": self.base}, {"sha": self.head}],
                          tree={"sha": tree})
        self.source = dict(sha=self.head, tree={"sha": tree})
        self.responses = {
            f"commits/{self.merged}/pulls": [self.pr],
            f"actions/workflows/ci.yml/runs?event=pull_request&head_sha={self.head}&per_page=1":
                dict(workflow_runs=[self.run]),
            "actions/runs/42/attempts/1/jobs?per_page=100": dict(total_count=2, jobs=self.jobs),
            f"git/commits/{self.tested}": self.merge,
            f"git/commits/{self.head}": self.source,
        }
        self.api = self.enterContext(patch.object(reuse, "api", side_effect=self.responses.__getitem__))

    def full(self):
        plan = changes.select(self.env)
        self.assertEqual(plan.native, changes.ALL)
        self.assertEqual(len(plan.outputs()["cli_matrix"]["include"]), 6)

    def test_deleted_branch_and_identical_squash(self):
        self.assertEqual(changes.select(self.env).outputs()["required"], ["changes"])

    def test_dependency_merge_warms_only_when_evidence_replaces_main_jobs(self):
        self.responses["actions/workflows/release.yml/runs?per_page=100"] = {"workflow_runs": []}
        env = dict(self.env, PLATFORM="all")
        with patch.object(changes, "changed_paths", return_value={"Cargo.lock"}):
            self.assertEqual(warm_cache.plan(env), list(warm_cache.rows("all")))
            self.evidence["conclusion"] = "abandoned"
            self.full()
            self.assertEqual(warm_cache.plan(env), [])

    def test_merge_commit_requires_the_verified_head_as_second_parent(self):
        for parent in (self.head, self.merged):
            merge = reuse.git("commit-tree", self.head + "^{tree}", "-p", self.base, "-p", parent,
                              "-m", "merge after review")
            self.responses[f"commits/{merge}/pulls"] = [self.pr]
            self.pr["merge_commit_sha"] = merge
            self.env["HEAD_SHA"] = merge
            if parent == self.head:
                self.assertEqual(changes.select(self.env).mode, "pr-reuse")
            else:
                self.full()

    def test_retry_requires_the_final_snapshot_and_a_fresh_gate(self):
        self.run.update(run_attempt=3, run_started_at="2026-01-01T09:50:00Z")
        for job in self.jobs:
            job.update(run_attempt=3, run_id=42, head_sha=self.head)
        self.jobs[-1]["started_at"] = "2026-01-01T09:55:00Z"
        report = dict(total_count=2, jobs=self.jobs)
        self.responses["actions/runs/42/attempts/3/jobs?per_page=100"] = report
        self.assertEqual(changes.select(self.env).mode, "pr-reuse")
        for row, field, invalid in (
            (self.jobs[0], "run_id", 43), (self.jobs[0], "run_attempt", 2),
            (self.jobs[0], "head_sha", self.base), (report, "total_count", 3),
            (self.jobs[-1], "started_at", "2026-01-01T09:45:00Z"),
            (self.evidence, "conclusion", "skipped"),
        ):
            with self.subTest(field=field), patch.dict(row, {field: invalid}):
                self.full()

    def test_direct_push_and_missing_api(self):
        self.responses[f"commits/{self.merged}/pulls"] = []
        self.full()
        for error in [OSError(), subprocess.TimeoutExpired("gh", 20), ValueError()]:
            self.api.side_effect = error
            self.full()

    def test_reject_untrusted_outdated_or_incomplete_runs(self):
        for subject, field, value in (
            (self.pr, "merged_at", None), (self.pr, "merge_commit_sha", self.head),
            (self.pr["base"], "sha", self.head), (self.pr["base"], "ref", "other"),
            (self.pr["head"], "repo", {"full_name": "fork/repo"}),
            (self.run, "event", "push"), (self.run, "path", ".github/workflows/other.yml"),
            (self.run, "head_sha", self.base), (self.run, "conclusion", "failure"),
            (self.run, "run_attempt", 2), (self.run, "status", "in_progress"),
            (self.run, "updated_at", "2026-01-01T10:15:00Z"),
            (self.jobs[0], "conclusion", "skipped"), (self.jobs[1], "conclusion", "cancelled"),
            (self.step, "name", f"Verify selected jobs (8@{self.tested})"),
            (self.step, "conclusion", "skipped"), (self.merge, "tree", {"sha": "different"}),
            (self.source, "tree", {"sha": "different"}), (self.merge, "parents", [{"sha": self.base}]),
        ):
            with self.subTest(field=field, value=value), patch.dict(subject, {field: value}):
                self.full()
        self.jobs.pop()
        self.full()

    def test_intervening_merge_even_with_unchanged_tree(self):
        prior = reuse.git("commit-tree", self.base + "^{tree}", "-p", self.base, "-m", "other")
        self.merge["parents"][0]["sha"] = prior
        self.full()
        self.env["BASE_SHA"] = prior
        self.full()

    def test_reuse_needs_one_successful_evidence_gate_for_the_same_attempt(self):
        for outcome in ("skipped", "cancelled", "abandoned", "failure", None):
            with self.subTest(outcome=outcome), patch.dict(self.evidence, {"conclusion": outcome}):
                self.full()
        for steps in ([self.step], [self.step, self.evidence, self.evidence]):
            with patch.dict(self.jobs[-1], {"steps": steps}):
                self.full()

    def test_ci_changes_always_run_locally_selected_checks(self):
        for path in ["ci/routing/reuse.py", "ci/api/manifest.json", "ci/bindings/check-jvm-api.py",
                     ".github/workflows/ci.yml"]:
            with patch.object(changes, "changed_paths", return_value={path}):
                self.full()
        self.api.assert_not_called()


class Gate(unittest.TestCase):
    @staticmethod
    def completed(plan):
        outputs = plan.outputs()
        needs = {key: {"result": "success"} for key in outputs["required"]}
        needs["changes"]["outputs"] = {
            key: value if isinstance(value, str) else json.dumps(value) for key, value in outputs.items()
        }
        needs["changes"]["outputs"]["boundaries"] = "success"
        return needs

    def test_crate_boundaries_required_even_on_light_routes(self):
        for path in ("AGENTS.md", "crates/cageforge-cli/src/main.rs", "Cargo.toml"):
            needs = self.completed(changes.pull_request({path}))
            outputs = needs["changes"]["outputs"]
            del outputs["boundaries"]
            for outcome in (None, "skipped", "cancelled", "failure"):
                with self.subTest(path=path, outcome=outcome), patch.dict(
                    outputs, {} if outcome is None else {"boundaries": outcome}
                ):
                    with self.assertRaisesRegex(ValueError, "crate boundary"):
                        gate.check_jobs(list(needs), needs)

    def test_complete_matrices_and_metadata_routes_pass(self):
        for path in ("README.md", "AGENTS.md", "crates/cageforge-linux/src/lib.rs",
                     "crates/bindings/cageforge-python/README.md", "crates/cageforge-cli/src/lib.rs"):
            with self.subTest(path=path):
                needs = self.completed(changes.pull_request({path}))
                gate.check_jobs(list(needs), needs)

    def test_matrix_success_cannot_hide_a_missing_interpreter_helper_or_target(self):
        needs = self.completed(changes.pull_request({"ci/api/manifest.json"}))
        outputs = needs["changes"]["outputs"]
        for key in ("java_matrix", "python_matrix", "common_matrix", "cli_matrix"):
            matrix = json.loads(outputs[key])
            if key == "common_matrix":
                matrix["include"][0]["share"] = False
            else:
                matrix["include"].pop()
            with self.subTest(key=key), patch.dict(outputs, {key: json.dumps(matrix)}):
                with self.assertRaisesRegex(ValueError, "matrix|helper"):
                    gate.check_jobs(list(needs), needs)
        for digest in ("", "0" * 64):
            with patch.dict(outputs, {"matrix_digest": digest}), self.assertRaisesRegex(ValueError, "matrix"):
                gate.check_jobs(list(needs), needs)
        for key in ("java_binding", "windows_sandbox", "common_components"):
            with patch.dict(outputs, {key: "false"}), self.assertRaises(ValueError):
                gate.check_jobs(list(needs), needs)

    def test_complete_matrix_requires_vm_and_native_prerequisites(self):
        needs = self.completed(changes.pull_request({"README.md"}))
        for job in ("python-linux-qemu", "java-linux-qemu", *changes.WINDOWS_PSEC):
            selected = {k: v for k, v in needs.items() if k != job}
            with self.subTest(job=job), self.assertRaisesRegex(ValueError, job):
                gate.check_jobs(list(selected), selected)

    def test_mixed_cli_requires_remaining_hosts_and_vm(self):
        needs = self.completed(changes.pull_request({
            "crates/cageforge-cli/src/main.rs", "crates/cageforge-windows/src/lib.rs",
        }))
        gate.check_jobs(list(needs), needs)
        for job in ("cli-linux", "cli-hosted", *changes.WINDOWS_PSEC):
            with patch.dict(needs[job], result="skipped"), self.assertRaisesRegex(ValueError, job):
                gate.check_jobs(list(needs), needs)
        outputs = needs["changes"]["outputs"]
        for hosts in ([], [{"runner": "windows-2025"}]):
            with patch.dict(outputs, cli_hosted_matrix=json.dumps({"include": hosts})):
                with self.assertRaisesRegex(ValueError, "cli_hosted"):
                    gate.check_jobs(list(needs), needs)

    def test_psec_jobs_are_required_together_only_for_windows(self):
        plan = changes.select({"EVENT_NAME": "workflow_dispatch", "MANUAL_SANDBOX": "windows"})
        required = plan.outputs()["required"]
        results = dict.fromkeys(required, "success")
        gate.verify(required, results)
        for job in changes.WINDOWS_PSEC:
            self.assertIn(job, required)
            with self.subTest(missing=job), self.assertRaisesRegex(ValueError, job):
                gate.verify(required, {key: value for key, value in results.items() if key != job})
            for status in ("skipped", "cancelled", "failure", "abandoned"):
                with self.subTest(job=job, status=status), self.assertRaisesRegex(ValueError, job):
                    gate.verify(required, {**results, job: status})

        docs = changes.pull_request({"AGENTS.md"}).outputs()
        gate.verify(docs["required"], {"changes": "success", **dict.fromkeys(changes.WINDOWS_PSEC, "skipped")})

    def test_runner_loss_and_skipped_dependents_are_reported_separately(self):
        required = ["changes", "java-binding", "python-binding", "java-linux-qemu",
                    "python-linux-qemu", "cli-build"]
        for status in ("abandoned", "cancelled"):
            needs = {
                "changes": {"result": "success"},
                "java-binding": {"result": status},
                "python-binding": {"result": status},
                "java-linux-qemu": {"result": "skipped"},
                "python-linux-qemu": {"result": "skipped"},
                "cli-build": {"result": "skipped"},
                "cli-packages": {"result": "skipped"},
            }
            with self.subTest(status=status):
                with self.assertRaises(ValueError) as error:
                    gate.check_jobs(required, needs)
                lines = str(error.exception).splitlines()
                self.assertEqual(lines[1].split(maxsplit=1), [status, "java-binding, python-binding"])
                self.assertEqual(lines[2].split(maxsplit=1),
                                 ["skipped", "cli-build, java-linux-qemu, python-linux-qemu"])

    def test_missing_and_unexpected_job_results_still_fail(self):
        with self.assertRaisesRegex(ValueError, r"missing\s+changes"):
            gate.check_jobs(["changes"], {"changes": {}})
        with self.assertRaisesRegex(ValueError, r"missing\s+workspace"):
            gate.verify(["changes", "workspace"], {"changes": "success"})
        with self.assertRaisesRegex(ValueError, r"abandoned\s+cli-build"):
            gate.verify(["changes"], {"changes": "success", "cli-build": "abandoned"})

    def test_package_workflow_requires_both_installer_and_consumer_checks(self):
        outputs = {"windows": "success", "consumer": "success"}
        needs = self.completed(changes.pull_request({"crates/cageforge-cli/Cargo.toml"}))
        needs["cli-packages"]["outputs"] = outputs
        gate.check_jobs(list(needs), needs)
        for suite in outputs:
            with patch.dict(outputs, {suite: "skipped"}), self.assertRaises(ValueError):
                gate.check_jobs(list(needs), needs)

    def test_release_requires_full_selection_and_each_package_result(self):
        tag = "v1.2.3"
        env = dict(EVENT_NAME="workflow_call", FORCE_FULL="true")
        for plan in (changes.select(env), changes.pull_request({changes.CLI_MANIFEST})):
            needs = self.completed(plan)
            with self.assertRaisesRegex(ValueError, "Release requires full CI"):
                gate.check_jobs(list(needs), needs, tag)
        needs = self.completed(changes.select({**env, "RELEASE_TAG": tag}))
        outputs = dict.fromkeys(("windows", "consumer", "jvm", "python"), "success")
        needs["cli-packages"]["outputs"] = outputs
        gate.check_jobs(list(needs), needs, tag)
        for suite in outputs:
            for status in ("skipped", "abandoned", "failure", "cancelled", ""):
                with self.subTest(suite=suite, status=status), patch.dict(outputs, {suite: status}):
                    with self.assertRaisesRegex(ValueError, suite):
                        gate.check_jobs(list(needs), needs, tag)

    def test_all_required_jobs_must_run(self):
        required = changes.select({"EVENT_NAME": "workflow_call", "FORCE_FULL": "true"}).outputs()["required"]
        results = dict.fromkeys(required, "success")
        gate.verify(required, {**results, "coverage-portable": "skipped"})
        for job in required:
            for result in ["abandoned", "cancelled", "skipped", "failure", None]:
                with self.subTest(job=job, result=result), self.assertRaises(ValueError):
                    gate.verify(required, {**results, job: result})
        with self.assertRaises(ValueError):
            gate.verify(required, {})
        with self.assertRaises(ValueError):
            gate.verify([], {})


if __name__ == "__main__":
    unittest.main()
