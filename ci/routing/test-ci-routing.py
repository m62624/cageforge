# SPDX-License-Identifier: Apache-2.0
"""Exercise PR routing against real Git diffs without scheduling runners."""
import os
import subprocess
import tempfile
from pathlib import Path

CLASSIFIER = Path(__file__).with_name("classify-changes.sh").resolve()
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
               FORCE_FULL="false", MANUAL_SANDBOX="none", PR_LABELS=labels,
               GITHUB_OUTPUT=str(report))
    subprocess.run(["bash", CLASSIFIER], cwd=repo, env=env, check=True)
    outputs = dict(line.split("=", 1) for line in report.read_text().splitlines())
    selected = {key for key, value in outputs.items() if value == "true"}
    if selected != expected:
        raise AssertionError(f"{paths}, labels={labels!r}: expected {expected}, got {selected}")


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
        check_route(repo, ["AGENTS.md", CLI + "AGENTS.md"], set())
        check_route(repo, [RELEASE_NOTES, ".github/workflows/labeler.yml"],
                    {"release_metadata_changed"})
        check_route(repo, [CLI + "README.md"], {"cli_only", "windows_sandbox", "cli_build"},
                    labels="sandbox-windows")
        for backend in ("linux", "macos", "windows"):
            check_route(repo, [f"crates/cageforge-{backend}/src/lib.rs"],
                        {"common_components", f"{backend}_sandbox", "cli_build"} | BINDINGS)
        for path in ("Cargo.lock", "ci/cli/check-cli.sh", "crates/cageforge-policy/README.md"):
            check_route(repo, [path], FULL)
        check_route(repo, [CLI + "Cargo.toml", "crates/cageforge-windows/src/lib.rs"], FULL | {"cli_packages"})
        check_route(repo, [CLI + "wix/main.wxs"], {"cli_only", "cli_packages"})
        check_route(repo, ["ci/dist/check-dist.py"], FULL | {"cli_packages"})
        check_route(repo, ["ci/dist/check-dist.py"], FULL, event="push")
        check_route(repo, [".github/workflows/cli-packages.yml"], (FULL - BINDINGS) | {"cli_packages"})


if __name__ == "__main__":
    main()
