# SPDX-License-Identifier: Apache-2.0
"""Exercise PR routing against real Git diffs without scheduling runners."""
from itertools import combinations
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import changes
from targets import PYTHON_VERSIONS, TARGETS

CLASSIFIER = Path(__file__).with_name("changes.py").resolve()
CLI = "crates/cageforge-cli/"
RELEASE_NOTES = ".github/release.yml"
NATIVE = {"linux_sandbox", "macos_sandbox", "windows_sandbox"}
BINDINGS = {"java_binding", "python_binding"}
FULL = {"common_components", "cli_build"} | NATIVE | BINDINGS


def git(repo, *args):
    return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()


def check_route(repo, paths, expected, labels="", event="pull_request"):
    base = git(repo, "rev-parse", "HEAD")
    for path in paths:
        file = repo / path
        file.parent.mkdir(parents=True, exist_ok=True)
        with file.open("a", encoding="utf-8") as stream:
            stream.write("change\n")
    git(repo, "add", "--", *paths)
    git(repo, "commit", "-qm", "fixture")

    report = repo / ".git" / "outputs"
    report.write_text("", encoding="utf-8")
    env = dict(os.environ, EVENT_NAME=event,
               GITHUB_REF="refs/heads/main" if event == "push" else "refs/pull/1/merge",
               BASE_SHA=base, HEAD_SHA=git(repo, "rev-parse", "HEAD"),
               FORCE_FULL="false", RELEASE_TAG="", MANUAL_SANDBOX="none",
               PR_LABELS=json.dumps(labels.split()), GH_TOKEN="", GITHUB_STEP_SUMMARY="",
               GITHUB_OUTPUT=str(report))
    subprocess.run([sys.executable, CLASSIFIER], cwd=repo, env=env, check=True)
    outputs = dict(line.split("=", 1) for line in report.read_text().splitlines())
    selected = {key for key, value in outputs.items() if value == "true"}
    if selected != expected:
        raise AssertionError(f"{paths}, labels={labels!r}: expected {expected}, got {selected}")
    return outputs


def main():
    with tempfile.TemporaryDirectory() as directory:
        repo = Path(directory)
        git(repo, "init", "-q")
        git(repo, "config", "user.email", "ci@example.invalid")
        git(repo, "config", "user.name", "CI fixture")
        git(repo, "config", "commit.gpgsign", "false")
        git(repo, "commit", "--allow-empty", "-qm", "base")
        catalog = "ci/artifacts.toml"
        checked = {"artifact_catalog_changed"}
        for event in ("pull_request", "push"):
            check_route(repo, [catalog], checked, event=event)
            check_route(repo, [catalog, "ci/routing/artifacts.py"], FULL | checked, event=event)
        check_route(repo, [catalog, CLI + "src/lib.rs"], {"cli_only"} | checked)
        check_route(repo, [catalog], {"linux_sandbox", "cli_build"} | checked, labels="sandbox-linux")
        for path in ("src/lib.rs", "README.md", "tests/cli.rs"):
            check_route(repo, [CLI + path], {"cli_only"})
        check_route(repo, [CLI + "Cargo.toml"], {"cli_only", "cli_build", "cli_packages"})
        check_route(repo, [CLI + "Cargo.toml", RELEASE_NOTES, "AGENTS.md"],
                    {"cli_only", "cli_build", "cli_packages", "release_metadata_changed"})
        instructions = ["AGENTS.md", CLI + "AGENTS.md", "ci/api/AGENTS.md", "ci/dist/AGENTS.md",
                        "crates/bindings/AGENTS.md", "crates/cageforge-windows/AGENTS.md"]
        for event in ("pull_request", "push"):
            check_route(repo, instructions, set(), event=event)
            check_route(repo, [*instructions, *changes.PROJECT_NOTES], set(), event=event)
        check_route(repo, [*instructions, CLI + "src/main.rs"], {"cli_only"})
        check_route(repo, [*instructions, "crates/cageforge/src/lib.rs"], FULL)
        check_route(repo, [*instructions, "ci/bindings/binding-process-fixture.rs"], FULL)
        check_route(repo, [RELEASE_NOTES, ".github/workflows/labeler.yml"],
                    {"release_metadata_changed"})
        for name, binding in (("jvm", "java_binding"), ("python", "python_binding")):
            check_route(repo, [f".github/workflows/{name}-release.yml"],
                        {"common_components", binding, "release_metadata_changed"})
        check_route(repo, [CLI + "README.md"], {"cli_only", "windows_sandbox", "cli_build"},
                    labels="sandbox-windows")
        for backend in ("linux", "macos", "windows"):
            check_route(repo, [f"crates/cageforge-{backend}/src/lib.rs"],
                        {"common_components", f"{backend}_sandbox", "cli_build"} | BINDINGS)
        for path in ("Cargo.lock", "ci/cli/check-cli.sh", "crates/cageforge-policy/src/lib.rs",
                     "crates/cageforge-backend-api/diagnostic-codes.md", "crates/new-backend/src/lib.rs"):
            check_route(repo, [path], FULL)
        check_route(repo, ["specs/0001-project-charter-and-licensing.md"], set())
        for path in ("crates/cageforge-policy/README.md", "README.md", "INSTALL.md",
                     "specs/0009-config-model.md", "specs/0019-cageforge-cli.md", "ci/cli/cli-manual.py",
                     "ci/api/capabilities.toml", "ci/bindings/jvm-examples.py"):
            check_route(repo, [path], FULL)
        check_route(repo, ["INSTALL.md", CLI + "src/lib.rs"], FULL)
        shared = "crates/cageforge-config/templates/gateway.toml"
        check_route(repo, [shared], FULL)
        check_route(repo, [shared, CLI + "src/manual.rs",
                           "specs/0019-cageforge-cli.md", "ci/cli/cli-manual.py", "README.md"], FULL)
        check_route(repo, [CLI + "src/lib.rs", "crates/cageforge-windows/src/lib.rs"],
                    {"cli_only", "common_components", "cli_build", "windows_sandbox"} | BINDINGS)
        check_route(repo, [*changes.PROJECT_NOTES, "crates/cageforge-windows/src/lib.rs"], FULL, event="push")
        check_route(repo, [CLI + "Cargo.toml", "crates/cageforge-windows/src/lib.rs"], FULL | {"cli_packages"})
        check_route(repo, [CLI + "wix/main.wxs"], {"cli_only", "cli_packages"})
        for source in ("check-dist.py", "installers.py", "install-from-archive.ps1", "install-from-archive.sh"):
            check_route(repo, [f"ci/dist/{source}"], FULL | {"cli_packages"})
        check_route(repo, ["Cargo.toml"], FULL | {"cli_packages"})
        check_route(repo, ["ci/dist/check-dist.py"], FULL, event="push")
        check_route(repo, [".github/workflows/cli-packages.yml"], FULL | {"cli_packages"})


class Selection(unittest.TestCase):
    def test_cli_tools_can_read_toml_on_native_and_cli_only_routes(self):
        for path in ("crates/cageforge-macos/src/lib.rs", CLI + "src/main.rs"):
            with self.subTest(path=path):
                selected = changes.pull_request({path}).outputs()["python_version"]
                self.assertGreaterEqual(tuple(map(int, selected.split("."))), (3, 11))

    def test_host_and_target_sets(self):
        for systems in ({"windows"}, {"linux"}, {"macos"}, {"linux", "windows"}, changes.ALL):
            paths = {f"crates/cageforge-{s}/src/lib.rs" for s in systems}
            result = changes.pull_request(paths).outputs()
            for name in ("common", "java"):
                hosts = result[name + "_matrix"]["include"]
                self.assertEqual({row["target"].lower() for row in hosts}, systems)
                self.assertEqual(len(hosts), len(systems))
            for name in ("python", "java"):
                for row in result[name + "_matrix"]["include"]:
                    triple, backend = changes.matrices.BINDING_MACHINES[row["runner"]]
                    system = row["target"].lower()
                    self.assertEqual(TARGETS[triple][0], system)
                    self.assertEqual(row["backend"], backend)
                    self.assertEqual(backend, "acl" if system == "windows" else system)
            self.assertCountEqual(
                [(row["target"].lower(), row["variant"], row["python"])
                 for row in result["python_matrix"]["include"]],
                [(system, kind, PYTHON_VERSIONS[kind])
                 for system in systems for kind in ("abi3", "free_threaded")],
            )
            for row in result["common_matrix"]["include"]:
                self.assertTrue(row["share"])
            targets = result["cli_matrix"]["include"]
            self.assertEqual(len(targets), 2 * len(systems))
            self.assertEqual(
                {row["target"]: row["helper_host"] for row in targets if row["helper_host"]},
                {triple: name for triple, name in (
                    ("x86_64-unknown-linux-gnu", "Linux"), ("x86_64-pc-windows-msvc", "Windows")
                ) if name.lower() in systems},
            )
            for system, suffix in (("linux", "unknown-linux-gnu"), ("windows", "pc-windows-msvc"),
                                   ("macos", "apple-darwin")):
                for arch in ("aarch64", "x86_64"):
                    self.assertEqual(f"{arch}-{suffix}" in {r["target"] for r in targets}, system in systems)
            jobs = result["required"]
            self.assertIn("workspace", jobs)
            for job in ("native-windows", "windows-psec-setup", "windows-psec-backend",
                        "windows-psec-integration"):
                self.assertEqual(job in jobs, "windows" in systems)
            for job in ("java-linux-qemu", "python-linux-qemu", "linux-arm64-trace",
                        "native-linux-offline-unix", "native-linux-arm64", "linux-bwrap-resources"):
                self.assertEqual(job in jobs, "linux" in systems)
        self.assertEqual(changes.pull_request({"crates/cageforge-bwrap/src/lib.rs"}).native, {"linux"})

    def test_mixed_cli_keeps_one_suite_per_system(self):
        hosted = {"windows": "windows-2025", "macos": "macos-latest"}
        for n in range(len(changes.ALL) + 1):
            for selection in combinations(sorted(changes.ALL), n):
                systems = set(selection)
                paths = {f"crates/cageforge-{s}/src/lib.rs" for s in systems}
                plan = changes.pull_request(paths | {CLI + "src/lib.rs"})
                with self.subTest(systems=systems):
                    for group in (plan.native, plan.common, plan.python, plan.java, plan.cli):
                        self.assertEqual(group, systems)
                    result = plan.outputs()
                    self.assertEqual("cli-linux" in result["required"], "linux" not in systems)
                    runners = [row["runner"] for row in result["cli_hosted_matrix"]["include"]]
                    self.assertEqual("cli-hosted" in result["required"], bool(runners))
                    self.assertCountEqual(runners, [hosted[s] for s in hosted.keys() - systems])

    def test_explicit_native_suite_alone_cannot_replace_the_cli_or_produce_helpers(self):
        with patch.object(changes, "changed_paths", return_value={CLI + "src/main.rs"}):
            plan = changes.select(dict(EVENT_NAME="pull_request", BASE_SHA="1", HEAD_SHA="2",
                                       PR_LABELS='["sandbox-linux","sandbox-windows"]'))
        result = plan.outputs()
        self.assertIn("cli-linux", result["required"])
        self.assertIn({"runner": "windows-2025"}, result["cli_hosted_matrix"]["include"])
        self.assertFalse(any(row["helper_host"] for row in result["cli_matrix"]["include"]))

    def test_platform_contracts_and_probes_select_their_consumers(self):
        for system, contract in (
            ("linux", "0014-linux-backend-implementation"),
            ("macos", "0017-macos-backend-implementation"),
            ("windows", "0016-windows-backend-implementation"),
        ):
            plan = changes.pull_request({f"specs/{contract}.md", CLI + "src/main.rs"})
            self.assertEqual(plan.native, {system})
        for path, system in changes.PLATFORM_INPUTS.items():
            with self.subTest(path=path):
                self.assertTrue((CLASSIFIER.parents[2] / path).is_file())
                native = changes.pull_request({f"crates/cageforge-{system}/src/lib.rs"})
                self.assertEqual(changes.pull_request({path}).outputs(), native.outputs())
                self.assertEqual(changes.pull_request({path, "Cargo.lock"}).native, changes.ALL)
        for path in ("specs/0016-new-contract.md", "ci/native/another-probe.py"):
            self.assertEqual(changes.pull_request({path}).native, changes.ALL)

    def test_shared_binding_adapter(self):
        adapter = "crates/bindings/cageforge-bindings-core/"
        common = {"changes", "workspace", "common-components", "java-binding",
                  "python-binding", "java-linux-qemu", "python-linux-qemu"}
        for file in ("src/lib.rs", "src/profile.rs", "Cargo.toml", "tests/adapter.rs"):
            with self.subTest(file=file):
                plan = changes.pull_request({adapter + file})
                for group in (plan.common, plan.java, plan.python):
                    self.assertEqual(group, changes.ALL)
                self.assertEqual(set(plan.outputs()["required"]), common)
                self.assertTrue(all(row["share"] for row in plan.outputs()["common_matrix"]["include"]))
        for extra in ("crates/bindings/cageforge-python/src/lib.rs",
                      "crates/bindings/cageforge-java/src/lib.rs",
                      "crates/cageforge-windows/src/lib.rs", CLI + "src/lib.rs",
                      "Cargo.toml", "Cargo.lock", "ci/api/operations.json"):
            with self.subTest(extra=extra):
                selected = changes.pull_request({adapter + "src/lib.rs", extra})
                self.assertEqual(set(selected.outputs()["required"]),
                                 common | set(changes.pull_request({extra}).outputs()["required"]))

    def test_binding_pr_and_mixed_inputs(self):
        java = "crates/bindings/cageforge-java/src/lib.rs"
        python = "crates/bindings/cageforge-python/src/lib.rs"
        for path, language, other in [(java, "java", "python"), (python, "python", "java")]:
            plan = changes.pull_request({path})
            self.assertEqual(getattr(plan, language), changes.ALL)
            self.assertFalse(getattr(plan, other))
            self.assertEqual(plan.native, changes.ALL if path == java else set())
            mixed = changes.pull_request({path, "crates/cageforge-macos/src/lib.rs"})
            self.assertEqual(getattr(mixed, other), {"macos"})
        for path in ("crates/cageforge-linux/src/helpers.rs", "ci/dist/targets.py",
                     "crates/cageforge-windows/build.rs"):
            self.assertIn("cli-packages", changes.pull_request({path}).outputs()["required"])

    def test_instructions_preserve_the_source_and_delivery_routes(self):
        guides = {"AGENTS.md", "crates/bindings/AGENTS.md", "ci/AGENTS.md",
                  "crates/cageforge-linux/AGENTS.md", CLI + "AGENTS.md"}
        self.assertEqual(changes.pull_request(guides).outputs()["required"], ["changes"])
        for paths in (
            {CLI + "src/main.rs"},
            {CLI + "src/main.rs", "crates/cageforge-windows/src/backend.rs"},
            {"crates/bindings/cageforge-bindings-core/src/profile.rs"},
            {"crates/cageforge-policy-compose/src/compose.rs"},
            {"ci/checks/crate_boundaries.py"},
            {"ci/dist/prepare-native-helpers.py"},
        ):
            with self.subTest(paths=paths):
                self.assertEqual(changes.pull_request(guides | paths).outputs(),
                                 changes.pull_request(paths).outputs())

    def test_helper_modules_keep_package_checks_after_moves(self):
        for owner in ("linux", "macos", "windows", "backend-api", "cli"):
            crate = f"crates/cageforge-{owner}/src/"
            for name in ("helpers.rs", "helpers/mod.rs", "helpers/layout.rs"):
                path = crate + name
                with self.subTest(path=path):
                    plan = changes.pull_request({path})
                    self.assertIn("cli-packages", plan.outputs()["required"])
                    if owner in changes.ALL:
                        self.assertEqual(plan.native, {owner})
                    if owner == "backend-api":
                        self.assertEqual(plan.native, changes.ALL)

    def test_cross_language_changes_select_every_native_consumer(self):
        for path in (
            "ci/api/operations.json", "ci/api/verify.py", "ci/bindings/python-runtime.py",
            "ci/bindings/jvm-api.txt", "ci/bindings/binding-process-fixture.rs",
            "crates/cageforge-config/examples/runnable/windows/network.toml",
            "crates/cageforge-config/schema.json", "crates/cageforge/examples/command.rs",
            "crates/cageforge/README.md", "crates/cageforge/src/lib.rs",
            "specs/0018-cageforge-facade.md", "specs/0025-dynamic-permission-escalation.md",
            "README.md", "ci/README.md",
        ):
            with self.subTest(path=path):
                plan = changes.pull_request({path, "AGENTS.md"})
                for systems in (plan.native, plan.common, plan.cli, plan.python, plan.java):
                    self.assertEqual(systems, changes.ALL)
                self.assertTrue({"java-linux-qemu", "python-linux-qemu", *changes.WINDOWS_PSEC}
                                <= set(plan.outputs()["required"]))

    def test_consumer_examples_stay_on_their_own_binding(self):
        for language, file in (("python", "permissions.py"), ("java", "SessionPolicy.java"),
                               ("java", "SessionPolicy.kt")):
            for suffix in ("README.md", f"examples/{file}"):
                path = f"crates/bindings/cageforge-{language}/{suffix}"
                with self.subTest(path=path):
                    plan = changes.pull_request({path, "crates/bindings/AGENTS.md"})
                    self.assertEqual(getattr(plan, language), changes.ALL)
                    self.assertIn(f"{language}-linux-qemu", plan.outputs()["required"])
                    self.assertFalse(plan.java if language == "python" else plan.python)

    def test_manual_and_release_validation_override_instruction_filter(self):
        with patch.object(changes, "changed_paths", return_value={"ci/dist/AGENTS.md"}):
            env = dict(EVENT_NAME="pull_request", BASE_SHA="1", HEAD_SHA="2")
            selected = changes.select({**env, "PR_LABELS": '["sandbox-windows"]'})
            self.assertEqual(selected.native, {"windows"})
            self.assertFalse(selected.packages)
            sync = changes.select({**env, "PR_BRANCH": "rc/v0.17.0"})
            self.assertEqual(sync.native, changes.ALL)
            self.assertEqual(changes.select({**env, "FORCE_FULL": "true"}).java, changes.ALL)

    def test_requested_runs(self):
        for event, flag in [("workflow_dispatch", {"MANUAL_SCOPE": "full"}),
                            ("workflow_call", {"FORCE_FULL": "true"}),
                            ("push", {"GITHUB_REF": "refs/tags/pin/v1", "FORCE_FULL": "true"})]:
            plan = changes.select(dict(EVENT_NAME=event, **flag))
            for group in (plan.common, plan.native, plan.java, plan.python, plan.cli):
                self.assertEqual(group, changes.ALL)
            self.assertFalse(plan.packages)
        one = changes.select(dict(EVENT_NAME="workflow_dispatch", MANUAL_SANDBOX="windows"))
        self.assertEqual(one.cli, {"windows"})
        with patch.object(changes, "changed_paths", return_value={"crates/cageforge-linux/src/lib.rs"}):
            plan = changes.select(dict(EVENT_NAME="pull_request", BASE_SHA="1", HEAD_SHA="2",
                                       PR_LABELS='["sandbox-macos","not sandbox-windows"]'))
            self.assertEqual(plan.native, {"macos", "linux"})

    def test_manual_python_scope_requires_native_consumers(self):
        plan = changes.select(dict(EVENT_NAME="workflow_dispatch", MANUAL_SCOPE="python"))
        self.assertEqual(plan.python, changes.ALL)
        self.assertTrue({"python-binding", "python-linux-qemu"} <= set(plan.outputs()["required"]))

    def test_tagged_packages_require_full_validation(self):
        env = dict(EVENT_NAME="workflow_call", RELEASE_TAG="v1.2.3")
        with self.assertRaisesRegex(ValueError, "full CI"):
            changes.select(env)
        plan = changes.select({**env, "FORCE_FULL": "true"})
        self.assertIn("cli-packages", plan.outputs()["required"])
        for group in (plan.common, plan.native, plan.java, plan.python, plan.cli):
            self.assertEqual(group, changes.ALL)

    def test_renames_and_deletions_include_old_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            git(repo, "init", "-q")
            git(repo, "config", "user.email", "ci@example.invalid")
            git(repo, "config", "user.name", "CI fixture")
            git(repo, "config", "commit.gpgsign", "false")
            git(repo, "commit", "--allow-empty", "-qm", "base")
            old = "crates/cageforge-windows/src/path with spaces.rs"
            new = "crates/cageforge-linux/src/two\nlines.rs"
            check_route(repo, [old], {"common_components", "windows_sandbox", "cli_build"} | BINDINGS)
            (repo / new).parent.mkdir(parents=True)
            git(repo, "mv", old, new)
            git(repo, "commit", "-qm", "rename")
            cwd = Path.cwd()
            try:
                os.chdir(repo)
                paths = changes.changed_paths("HEAD^", "HEAD", True)
                self.assertEqual(paths, {old, new})
                self.assertEqual(changes.pull_request(paths).native, {"linux", "windows"})
                git(repo, "rm", new)
                git(repo, "commit", "-qm", "delete")
                paths = changes.changed_paths("HEAD^", "HEAD", True)
                self.assertEqual(paths, {new})
                self.assertEqual(changes.pull_request(paths).native, {"linux"})
                adapter = "crates/bindings/cageforge-bindings-core/src/lib.rs"
                python = "crates/bindings/cageforge-python/src/lib.rs"
                check_route(repo, [adapter], {"common_components"} | BINDINGS)
                (repo / python).parent.mkdir(parents=True)
                git(repo, "mv", adapter, python)
                git(repo, "commit", "-qm", "move binding source")
                paths = changes.changed_paths("HEAD^", "HEAD", True)
                self.assertEqual(paths, {adapter, python})
                self.assertEqual(changes.pull_request(paths).java, changes.ALL)
                old = "crates/cageforge-linux/src/helpers/layout.rs"
                new = CLI + "src/layout.rs"
                check_route(repo, [old], {"common_components", "linux_sandbox", "cli_build",
                                          "cli_packages"} | BINDINGS)
                (repo / new).parent.mkdir(parents=True)
                git(repo, "mv", old, new)
                git(repo, "commit", "-qm", "move helper module")
                paths = changes.changed_paths("HEAD^", "HEAD", True)
                self.assertEqual(paths, {old, new})
                jobs = changes.pull_request(paths).outputs()["required"]
                self.assertTrue({"cli-packages", "native-linux", "cli-hosted"} <= set(jobs))
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    main()
    unittest.main()
