#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Measure child readiness and completion inside a disposable native test machine."""

import argparse
import concurrent.futures
import json
import math
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
import time


def launch(cli, root, config, timeout):
    program = (["cmd.exe", "/d", "/c", "type job.log"] if os.name == "nt"
               else ["/usr/bin/grep", "ready", "job.log"])
    start = time.perf_counter_ns()
    with tempfile.TemporaryFile() as errors:
        with subprocess.Popen([cli, "run", "--config", config, "--", *program],
                              cwd=root, stdout=subprocess.PIPE, stderr=errors) as child:
            try:
                with concurrent.futures.ThreadPoolExecutor(1) as pool:
                    line = pool.submit(child.stdout.readline)
                    try:
                        marker = line.result(timeout)
                        ready = time.perf_counter_ns()
                        child.wait(timeout)
                    finally:
                        if child.poll() is None:
                            child.kill()
            finally:
                child.wait()
            if child.returncode or marker.strip() != b"ready":
                errors.seek(0)
                raise RuntimeError(errors.read().decode(errors="replace"))
    return (ready - start) / 1e6, (time.perf_counter_ns() - start) / 1e6


def profile(root, rules):
    config = root / f"p{rules}.toml"
    globs = "".join(
        f'  {{ target = "workspace-glob", pattern = "tree/**/*.secret{i}", access = "deny" }},\n'
        for i in range(rules))
    config.write_text('''default_profile = "p"
[profiles.p]
workspace_roots = { "." = true }
[profiles.p.filesystem]
mode = "restricted"
rules = [
  { target = "minimal", access = "read" },
  { target = "workspace-root", access = "read" },
''' + globs + ''']
[profiles.p.network]
mode = "disabled"
''', encoding="utf8")
    return config


def measure(args, root, count, depth):
    (root / "job.log").write_text("ready\n", encoding="ascii")
    leaf = root / "tree" / Path(*(["d"] * (depth - 1)))
    leaf.mkdir(parents=True)
    ids = list(range(count))
    if args.shuffle:
        random.Random(42).shuffle(ids)
    for i in ids:
        (leaf / f"{i:06}.txt").touch()
    for rules in args.rules:
        config = profile(root, rules)
        def run(path):
            return launch(args.cli, root, path, args.timeout)
        first = run(config)
        samples = [run(config) for _ in range(args.repeat)]
        result = dict(files=count, depth=depth, rules=rules, shuffle=args.shuffle,
                      first_ms=first, samples_ms=samples,
                      median_ms=statistics.median(t for t, _ in samples),
                      p95_ms=sorted(t for t, _ in samples)[math.ceil(.95 * len(samples)) - 1])
        if args.changes:
            added = leaf / "new.txt"
            added.touch()
            result["changed_ms"] = run(config)
            added.unlink()
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                result["same_ms"] = list(pool.map(run, [config, config]))
                result["different_ms"] = list(pool.map(run, [config, profile(root, rules + 1)]))
        print(json.dumps(result), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--files", type=int, nargs="+", default=[0, 100, 1000, 10000, 100000])
    parser.add_argument("--depth", type=int, nargs="+", default=[1, 8, 32, 128])
    parser.add_argument("--rules", type=int, nargs="+", default=[0, 1, 4, 16])
    parser.add_argument("--repeat", type=int, default=20)
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--shuffle", action="store_true")
    parser.add_argument("--changes", action="store_true")
    args = parser.parse_args()
    args.cli = args.cli.resolve(strict=True)
    for count in args.files:
        for depth in args.depth:
            with tempfile.TemporaryDirectory() as directory:
                measure(args, Path(directory), count, depth)


if __name__ == "__main__":
    main()
