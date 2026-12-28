# SPDX-License-Identifier: Apache-2.0
"""Check cache scope, job independence and real Cargo arguments without hosting a release."""
import itertools
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import yaml

import changes
import matrices
import warm_cache

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github/workflows"


def workflow(name):
    return yaml.safe_load((WORKFLOWS / f"{name}.yml").read_text(encoding="utf-8"))


WARM = workflow("warm-cache")
JOB = WARM["jobs"]["warm"]
MAIN = "refs/heads/main"


def cache(job):
    step, = (s for s in job["steps"] if s.get("uses", "").startswith("Swatinem/rust-cache@"))
    return step["with"]


class CacheTests(unittest.TestCase):
    def test_selection(self):
        events = ["push", "schedule", "workflow_dispatch", "pull_request", "workflow_run"]
        refs = [MAIN, "refs/pull/1/merge", "refs/heads/dev", "refs/tags/pin/v1.0.0"]
        modes = ["main", "pr-reuse", "release-sync"]
        statuses = ["queued", "in_progress", "waiting", "completed"]
        for event, ref, mode, status in itertools.product(events, refs, modes, statuses):
            with self.subTest(event=event, ref=ref, mode=mode, status=status):
                runs = {"workflow_runs": [{"status": "completed"}, {"status": status}]}
                env = dict(EVENT_NAME=event, GITHUB_REF=ref, PLATFORM="all")
                with patch("changes.select", return_value=changes.Plan(mode=mode)), \
                        patch("reuse.api", return_value=runs), patch("builtins.print"):
                    selected = warm_cache.plan(env)
                trigger = event in ("schedule", "workflow_dispatch") or (event == "push" and mode == "pr-reuse")
                self.assertEqual(bool(selected), trigger and ref == MAIN and status == "completed")

    def test_isolation(self):
        # PyYAML also reads an unquoted YAML 1.1 'on' key as True.
        triggers = WARM.get("on", WARM.get(True))
        self.assertEqual(set(triggers), {"workflow_dispatch", "push", "schedule"})
        self.assertEqual(triggers["push"]["branches"], ["main"])
        self.assertIn("Cargo.lock", triggers["push"]["paths"])
        self.assertEqual(WARM["jobs"]["plan"]["if"], "github.ref == 'refs/heads/main'")
        self.assertEqual(JOB["needs"], "plan")
        self.assertFalse(JOB["strategy"]["fail-fast"])
        self.assertIn("matrix.key", JOB["concurrency"]["group"])
        self.assertEqual(WARM["permissions"], {"contents": "read"})
        self.assertNotIn("permissions", JOB)
        self.assertNotIn("concurrency", WARM)
        for file in WORKFLOWS.glob("*.yml"):
            if file.stem != "warm-cache":
                self.assertNotIn("workflows/warm-cache.yml", file.read_text(encoding="utf-8"))

    def test_hosts_and_targets_match_consumers(self):
        ci = workflow("ci")["jobs"]
        release = workflow("jvm-release")["jobs"]["native"]
        release_key = cache(release)["shared-key"]
        host_key = cache(ci["java-binding"])["shared-key"]
        self.assertEqual(cache(ci["python-binding"])["shared-key"], host_key)
        self.assertEqual(cache(ci["cli-build"])["shared-key"], release_key.replace("rust_target", "target"))
        expected = {(row["runner"], row["rust_target"]):
                    release_key.replace("${{ matrix.runner }}", row["runner"])
                               .replace("${{ matrix.rust_target }}", row["rust_target"])
                    for row in release["strategy"]["matrix"]["include"]}
        for host in matrices.bindings(changes.ALL):
            runner = host["runner"]
            expected[runner, ""] = host_key.replace("${{ matrix.runner }}", runner)
        rows = list(warm_cache.rows("all"))
        self.assertEqual(len(rows), len(set(row["key"] for row in rows)))
        self.assertEqual({(r["runner"], r["target"]): r["key"] for r in rows}, expected)
        for system in changes.ALL:
            selected = list(warm_cache.rows(system))
            self.assertEqual({r["target"] for r in selected},
                             {t for t, (s, _) in matrices.TARGETS.items() if s == system} | {""})
            self.assertEqual([r["runner"] for r in selected if not r["target"]], [matrices.HOSTS[system][1]])
        with self.assertRaises(ValueError):
            list(warm_cache.rows("other"))

    def test_release_toolchains(self):
        # rust-cache includes the toolchain and CARGO_* environment in the key.
        for name, job, target in (("jvm-release", "native", "rust_target"),
                                  ("python-release", "wheel", "target"),
                                  ("cli-packages", "build-local-artifacts", "targets[0]"),
                                  ("ci", "cli-build", "target"), ("warm-cache", "warm", "target")):
            with self.subTest(workflow=name):
                steps = workflow(name)["jobs"][job]["steps"]
                cache_step = next(s for s in steps if s.get("uses") == "Swatinem/rust-cache@v2")
                tool, = (s for s in steps[:steps.index(cache_step)]
                         if s.get("uses") == "dtolnay/rust-toolchain@stable")
                self.assertEqual(tool["with"]["targets"], "${{ matrix." + target + " }}")
                if "if" in tool:
                    self.assertEqual(tool["if"], cache_step["if"])

    def test_lookup_and_restore(self):
        lookup, restore, build = JOB["steps"][-3:]
        self.assertEqual(lookup["with"]["lookup-only"], "true")
        self.assertEqual(lookup["with"]["save-if"], "false")
        self.assertNotIn("lookup-only", restore["with"])
        self.assertEqual(restore["with"]["save-if"], "${{ github.ref == 'refs/heads/main' }}")
        for step in (lookup, restore):
            self.assertEqual(step["with"]["shared-key"], "${{ matrix.key }}")
            self.assertEqual(step["with"]["cache-bin"], "${{ matrix.target == '' }}")
        # A hit at either step must stop the build, including a late save by CI.
        self.assertEqual(restore["if"], f"steps.{lookup['id']}.outputs.cache-hit == 'false'")
        self.assertEqual(build["if"], f"steps.{restore['id']}.outputs.cache-hit == 'false'")

    def test_build_arguments(self):
        build = JOB["steps"][-1]
        cli = {r["target"]: r["feature"] for r in matrices.builds(changes.ALL, []) if not r["zig"]}
        for row in warm_cache.rows("all"):
            with self.subTest(key=row["key"]):
                target = row["target"]
                args = ["build", "--locked", "--release", "--lib", "--no-default-features"]
                if target in cli:
                    args.extend(["-p", "cageforge-cli", "--features", cli[target]])
                else:
                    args.extend(["-p", "cageforge-java"])
                if target:
                    args.extend(["--target", target])
                shell = 'cargo() { printf "%s\\n" "$@"; }\n' + build["run"]
                actual = subprocess.check_output(["bash", "-c", shell], text=True,
                                                 env=dict(os.environ, TARGET=target, FEATURE=row["feature"]))
                self.assertEqual(actual.splitlines(), args)


if __name__ == "__main__":
    unittest.main()
