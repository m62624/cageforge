# SPDX-License-Identifier: Apache-2.0
"""Fill missing main caches without placing jobs on the release path."""
import json
import os

import changes
import matrices
import reuse


def rows(platform):
    systems = changes.ALL if platform == "all" else {platform}
    if not systems <= changes.ALL:
        raise ValueError(f"Unknown platform: {platform}")
    for host in matrices.bindings(systems):
        # Host builds write target/release. Explicit targets use a different directory.
        runner = host["runner"]
        yield dict(runner=runner, target="", feature="", key=f"host-bindings-{runner}")
    for build in matrices.builds(systems, []):
        runner, target, feature = build["runner"], build["target"], build["feature"]
        if build["zig"]:
            # The Linux ARM64 JVM build runs natively. Only the CLI cross
            # check uses Zig, with a separate toolchain and cache key.
            runner, feature = "ubuntu-24.04-arm", ""
        yield dict(runner=runner, target=target, feature=feature, key=f"release-{runner}-{target}")


def plan(env):
    if env["GITHUB_REF"] != "refs/heads/main":
        return []
    # Full main CI already saves its own caches. A release version sync
    # only changes workspace versions, which rust-cache excludes.
    if env["EVENT_NAME"] == "push" and changes.select(env).mode != "pr-reuse":
        return []
    if env["EVENT_NAME"] not in ("push", "schedule", "workflow_dispatch"):
        return []
    runs = reuse.api("actions/workflows/release.yml/runs?per_page=100")["workflow_runs"]
    if any(run["status"] != "completed" for run in runs):
        print("A release is running. Leave the runners available.")
        return []
    return list(rows(env["PLATFORM"]))


if __name__ == "__main__":
    selected = plan(os.environ)
    if selected:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            print("matrix=" + json.dumps({"include": selected}), file=stream)
