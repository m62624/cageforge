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
import sys
import tempfile
import time


class ScanLimit(RuntimeError):
    """The unchanged Linux budget includes intermediate directories."""


def collect_usage(child, timeout):
    if os.name == "nt":
        child.wait(timeout)
        return {}
    # wait4 accounts for the CLI and waited-for descendants per launch, even
    # when measuring concurrent policies. ru_maxrss is a maximum, not a sum.
    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        result = pool.submit(os.wait4, child.pid, 0)
        try:
            _, status, usage = result.result(timeout)
        except concurrent.futures.TimeoutError:
            child.kill()
            child.returncode = os.waitstatus_to_exitcode(result.result()[1])
            raise
        child.returncode = os.waitstatus_to_exitcode(status)
    return dict(cpu_ms=(usage.ru_utime + usage.ru_stime) * 1000,
                peak_kib=usage.ru_maxrss / (1024 if sys.platform == "darwin" else 1),
                input_blocks=usage.ru_inblock, output_blocks=usage.ru_oublock)


def launch(cli, root, config, timeout):
    program = ([str(Path(os.environ["SystemRoot"]) / "System32/cmd.exe"), "/d", "/c", "type job.log"] if os.name == "nt"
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
                        metrics = collect_usage(child, timeout)
                    finally:
                        if child.poll() is None:
                            child.kill()
            finally:
                child.wait()
            if child.returncode or marker.strip() != b"ready":
                errors.seek(0)
                message = errors.read().decode(errors="replace")
                if not marker and "[linux_glob_scan_entry_limit_exceeded]" in message:
                    raise ScanLimit(message)
                raise RuntimeError(message)
    return dict(ready_ms=(ready - start) / 1e6, total_ms=(time.perf_counter_ns() - start) / 1e6,
                **metrics)


def profile(root, rules, windows_backend):
    config = root / f"p{rules}.toml"
    globs = "".join(
        f'  {{ glob = "tree/**/*.secret{i}", access = "deny" }},\n'
        for i in range(rules))
    config.write_text('''default_profile = "p"
[profiles.p]
[profiles.p.filesystem]
mode = "restricted"
paths = [
  { path = ".", access = "read" },
''' + globs + ''']
[profiles.p.network]
mode = "disabled"
''', encoding="utf8")
    if os.name == "nt":
        with config.open("a", encoding="utf8") as file:
            file.write(f'[profiles.p.platforms.windows]\nbackend = "{windows_backend}"\n')
            file.write('[profiles.p.platforms.windows.local_ipc]\nwindows_named_pipe_mode = "os_policy"\n')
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
    # MXC cannot enforce globs. Keep the zero-rule baseline on the same backend.
    # --changes also measures a second policy with one more glob.
    windows_backend = "acl" if any(args.rules) or args.changes else "auto"
    for rules in args.rules:
        config = profile(root, rules, windows_backend)
        def run(path):
            return launch(args.cli, root, path, args.timeout)
        result = dict(files=count, depth=depth, rules=rules, shuffle=args.shuffle)
        try:
            result["first"] = run(config)
        except ScanLimit:
            if not (sys.platform == "linux" and rules and count + depth - 1 > 100000):
                raise
            print(json.dumps(dict(result, error="linux_glob_scan_entry_limit_exceeded")), flush=True)
            continue
        samples = [run(config) for _ in range(args.repeat)]
        latencies = sorted(s["ready_ms"] for s in samples)
        result.update(samples=samples, median_ms=statistics.median(latencies),
                      p95_ms=latencies[math.ceil(.95 * len(samples)) - 1])
        if args.changes and sys.platform == "linux" and count + depth > 100000:
            result["changes_skipped"] = "additional file or concurrent glob exceeds scan budget"
        elif args.changes:
            added = leaf / f"new-{rules}.txt"
            added.touch()
            result["changed"] = run(config)
            if os.name != "nt":
                added.unlink()
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                result["same"] = list(pool.map(run, [config, config]))
                result["different"] = list(pool.map(run, [config, profile(root, rules + 1, windows_backend)]))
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
    parser.add_argument("--windows-fixtures", type=Path,
                        help="New directory on a disposable Windows runner with a dedicated setup. "
                             "Glob rules and --changes require setup install --windows-backend acl. "
                             "Uses OS pipe policy. Retain fixtures until setup uninstall.")
    args = parser.parse_args()
    if args.repeat < 1 or args.timeout < 1 or min(args.depth) < 1 or min(args.files + args.rules) < 0:
        parser.error("invalid measurement range")
    if os.name == "nt":
        if not args.windows_fixtures:
            parser.error("Windows requires --windows-fixtures on a disposable runner")
        args.windows_fixtures = args.windows_fixtures.resolve()
        args.windows_fixtures.mkdir()
    args.cli = args.cli.resolve(strict=True)
    for count in args.files:
        for depth in args.depth:
            if os.name == "nt":
                root = Path(tempfile.mkdtemp(dir=args.windows_fixtures))
                measure(args, root, count, depth)
                continue
            with tempfile.TemporaryDirectory() as directory:
                measure(args, Path(directory), count, depth)


if __name__ == "__main__":
    main()
