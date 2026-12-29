# SPDX-License-Identifier: Apache-2.0
"""Run the published facade snippets from a consumer with one Cargo dependency."""
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from threading import Thread

ROOT = Path(__file__).resolve().parents[2]
CRATE = ROOT / "crates/cageforge"
HARNESS = Path(__file__).with_suffix(".rs")
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
JOB = "start\nready\ndone\n"
SEARCH = "2:ready\n3:done\n"
ONE_SHOT = "2:ready\n"
README = {
    "Session on Linux and macOS": ("session", "unix"),
    "Session on Windows": ("session", "windows"),
    "Set options for one command": ("command_options", "all"),
    "Approve a permission change": ("permission_session", "all"),
    "Review each command before it starts": ("permission_launch", "all"),
    "OneShot on Linux and macOS": ("one_shot", "unix"),
    "OneShot on Windows": ("one_shot", "windows"),
    "Paths on Linux and macOS": ("paths", "unix"),
    "Paths on Windows": ("paths", "windows"),
    "Check Windows setup": ("setup", "windows"),
    "Windows proxy profile": ("proxy", "windows"),
    "Launch plan on Linux and macOS": ("plan", "unix"),
    "Launch plan on Windows": ("plan", "windows"),
}
RUSTDOC = {
    "src/journal.rs": ("journal", "all"),
    "src/launch.rs": ("helpers", "all"),
}


def code_blocks(text):
    """Expand hidden Rustdoc lines in the same source used for publication."""
    heading = ""
    for match in re.finditer(r"^#+ ([^\n]+)$|^```([^\n]*)\n([\s\S]*?)^```[ \t]*$", text, re.MULTILINE):
        title, attrs, body = match.groups()
        if title:
            heading = title
            continue
        flags = set(attrs.split(","))
        if "compile_fail" in flags:
            continue  # cargo test --doc verifies the intentionally ill-typed examples.
        if not flags.intersection({"rust", "", "no_run", "ignore", "should_panic", "edition2024"}):
            continue
        code = re.sub(r"^#(?: |$)", "", body, flags=re.MULTILINE)
        yield heading, attrs, code


def samples(text, schema, system, comment_file=None):
    missing = dict(schema)
    for heading, attrs, code in code_blocks(text):
        key = comment_file or heading
        if key not in missing:
            raise ValueError(f"Unclassified or duplicate facade example {key!r}")
        name, family = missing.pop(key)
        if family != "all" and family != ("windows" if system == "windows" else "unix"):
            continue
        origin = comment_file or f"README.md#{heading}"
        identity = hashlib.sha256(f"{origin}\n{attrs}\n{code}".encode()).hexdigest()
        yield name, {"source": identity, "origin": origin, "code": code}
    if missing:
        raise ValueError(f"Missing facade examples {sorted(missing)}")


def readme(text, system):
    return dict(samples(text, README, system))


def discover(system):
    examples = readme((CRATE / "README.md").read_text(encoding="utf-8"), system)
    missing = dict(RUSTDOC)
    for file in sorted((CRATE / "src").rglob("*.rs")):
        path = file.relative_to(CRATE).as_posix()
        text = "\n".join(re.findall(r"^[ \t]*//[/!] ?(.*)$", file.read_text(encoding="utf-8"), re.MULTILINE))
        if not list(code_blocks(text)):
            continue
        schema = {path: missing.pop(path)} if path in missing else {}
        examples.update(samples(text, schema, system, path))
    if missing:
        raise ValueError(f"Missing Rustdoc examples {sorted(missing)}")
    return examples


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def identity(samples):
    inputs = [HARNESS.read_text(encoding="utf-8"), {k: item["source"] for k, item in samples.items()}]
    return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()


def binary(folder, system):
    return folder / ("facade-docs.exe" if system == "windows" else "facade-docs")


def build(system, offline, *, check=False, target=None):
    sources = discover(system)
    with tempfile.TemporaryDirectory(prefix="facade-docs-") as tmp:
        app = Path(tmp)
        src = app / "src"
        src.mkdir()
        manifest = ('[workspace]\n[package]\nname = "facade-docs"\nversion = "0.0.0"\n'
                    'edition = "2024"\npublish = false\n[features]\ndefault = ["config"]\n'
                    'config = ["cageforge/config"]\n[dependencies]\n'
                    f'cageforge = {{ path = {json.dumps(CRATE.as_posix())} }}\n')
        (app / "Cargo.toml").write_text(manifest, encoding="utf-8")
        shutil.copyfile(ROOT / "Cargo.lock", app / "Cargo.lock")
        shutil.copyfile(HARNESS, src / "main.rs")
        (src / "input.sha256").write_text(identity(sources), encoding="ascii")
        for name, sample in sources.items():
            (src / f"{name}.rs").write_text(sample["code"], encoding="utf-8")
        command = ["cargo", "check" if check else "build", "-j", "2"]
        if offline:
            command.append("--offline")
        if target:
            command.extend(["--target", target])
        subprocess.run(command, check=True, cwd=app, env=dict(os.environ, CARGO_TARGET_DIR=str(TARGET)))
    return binary(TARGET / "debug", system)


@contextmanager
def origin(project):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(200 if self.path == "/probe" else 404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        address = f"127.0.0.1:{server.server_port}"
        profile = ROOT / "crates/cageforge-config/examples/runnable/windows/network.toml"
        source = profile.read_text(encoding="utf-8")
        rule = 'pattern = "127.0.0.1:8080"'
        if source.count(rule) != 1:
            raise ValueError("The Windows proxy profile must allow the local origin")
        (project / "network.toml").write_text(source.replace(rule, f'pattern = "{address}"'), encoding="utf-8")
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://{address}/probe"
        finally:
            server.shutdown()
            thread.join()
    if requests != ["/probe"]:
        raise ValueError(f"MXC proxy expected exactly one loopback request, got {requests!r}")


def check_output(name, output, system):
    if name == "plan":
        lines = output.splitlines()
        expected = r'Program "C:\\Windows\\System32\\cmd.exe"' if system == "windows" else 'Program "/bin/cat"'
        if (lines and lines[0] == expected and lines[1:-1] == JOB.splitlines()
                and re.fullmatch(r"Result exit (status|code): 0(x0+)?", lines[-1])):
            return
    elif output == {"session": SEARCH, "one_shot": ONE_SHOT, "journal": "readme-probe 1.0\n"}.get(name, ""):
        return
    raise ValueError(f"{name} Rust {system}: unexpected documentation example output {output!r}")


def check_journal(path):
    exits = []
    for line in path.read_text(encoding="utf-8").splitlines():
        event = json.loads(line).get("event", {})
        if event.get("operation") == "workload_exit":
            exits.append(event.get("exit_code"))
    if exits != [0]:
        raise ValueError(f"Expected one successful workload exit in the trace journal, got {exits!r}")


def expected(system, executable):
    harness = hashlib.sha256(HARNESS.read_text(encoding="utf-8").encode()).hexdigest()
    return [{"id": name, "origin": row["origin"], "source": row["source"], "harness": harness,
             "os": system, "language": "rust", "result": "passed", "binary": executable}
            for name, row in discover(system).items()]


def run(executable, base, system):
    print(f"Running facade README and Rustdoc from {executable}", flush=True)
    built = subprocess.check_output([executable, "--source-digest"], text=True, timeout=15).strip()
    if built != identity(discover(system)):
        raise ValueError("The executable belongs to a different facade README or Rustdoc revision")
    project = base / "project"
    project.mkdir()
    (project / "secrets").mkdir()
    (project / "job.log").write_text(JOB, encoding="ascii", newline="\n")
    (base / "reports").mkdir()
    (base / "reports/result.txt").write_bytes(b"confirmed")
    tool = "readme-probe.exe" if system == "windows" else "readme-probe"
    shutil.copy2(executable, project / tool)
    results = []
    for row in expected(system, digest(executable)):
        name = row["id"]
        cmd = [executable, name]
        if name == "proxy":
            with origin(project) as url:
                output = subprocess.check_output([*cmd, url], cwd=project, timeout=90, text=True)
        else:
            output = subprocess.check_output(cmd, cwd=project, timeout=90, text=True)
        check_output(name, output, system)
        if name == "journal":
            check_journal(base / "trace.jsonl")
        print(f"Verified {row['origin']}", flush=True)
        results.append(row)
    return results


def validate(rows, system, local=False):
    if not rows or not re.fullmatch("[a-f0-9]{64}", rows[0]["binary"]):
        raise ValueError(f"{system}: missing Rust documentation result or binary")
    executable = digest(binary(TARGET / "debug", system)) if local else rows[0]["binary"]
    planned = expected(system, executable)
    if rows != planned:
        seen = {row["id"]: row for row in rows}
        changed = [row["origin"] for row in planned if seen.get(row["id"]) != row]
        raise ValueError(f"{system}: inconsistent README or Rustdoc results {changed}")
