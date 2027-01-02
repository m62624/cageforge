# SPDX-License-Identifier: Apache-2.0
"""Match native CLI evidence to the published documents, profiles and selected build."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tomllib

import readme_examples

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "crates/cageforge-config/examples"
PLATFORM = {"linux": "linux", "darwin": "macos", "win32": "windows"}[sys.platform]
NETWORK = {"direct-network.toml", "network-gateway.toml", "network-limits.toml", "permission-inheritance.toml",
           "profile-inheritance.toml", "platform-targets-windows.toml",
           "platform-targets-unix.toml", "network-deny.toml"}
# Negative controls only. Windows runs the published document successfully.
DESKTOP_CONTROL_DENIALS = {
    "linux": {"code": "linux_gui_unavailable", "operation": "prepare_display"},
    "windows": {"code": "windows_unsupported_capability", "field": "local_ipc.windows_named_pipe_mode",
                "resource": {"kind": "capability", "value": "network_windows_named_pipe_rules"}},
}


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def revision():
    if sha := os.getenv("CAGEFORGE_REVISION"):
        return sha
    if (ROOT / ".git").exists():
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if sha := os.getenv("GITHUB_SHA"):
        return sha
    archive = Path("/mnt/cageforge-source/source_archive")
    if os.getenv("CAGEFORGE_SOURCE_ROOT") and archive.is_file():
        # A trusted guest launcher may predate the revision environment variable.
        # Git records the full object ID in the archive's global PAX header.
        with tarfile.open(archive, "r:*") as source:
            comment = source.pax_headers.get("comment", "")
            if re.fullmatch("[a-f0-9]{40}", comment):
                return comment
        return "archive-sha256-" + digest(archive)
    if os.getenv("CI"):
        raise RuntimeError("CAGEFORGE_REVISION is required for a CI source archive")
    return "local-source-" + digest(ROOT / "Cargo.lock")


def fields(table, prefix=""):
    for key, value in table.items():
        name = prefix + key
        yield name
        if key in ("filters", "set"):
            continue
        if isinstance(value, dict):
            yield from fields(value, name + ".")
        elif isinstance(value, list):
            for row in value:
                if isinstance(row, dict):
                    yield from fields(row, name + "[].")


def inventory(suite, system=None):
    """Enumerate each default selection and every explicit name in a multi-profile file."""
    system = system or PLATFORM
    if suite not in {"build", "offline", "network"}:
        raise ValueError(f"Unknown suite {suite}")
    for path in sorted(EXAMPLES.rglob("*.toml")):
        name = path.relative_to(EXAMPLES).as_posix()
        if name.startswith("runnable/") and not name.startswith(f"runnable/{system}/"):
            continue
        if name == ("platform-targets-unix.toml" if system == "windows" else "platform-targets-windows.toml"):
            continue
        document = tomllib.loads(path.read_text(encoding="utf-8"))
        profiles, default = document["profiles"], document["default_profile"]
        assert default in profiles, f"{name}: missing default profile {default}"
        for selection in [None, *(profiles if len(profiles) > 1 else [])]:
            profile = selection or default
            group = "build" if name == "build.toml" else "network" if name in NETWORK else "offline"
            if name == "runnable/windows/network.toml" and profile != "offline":
                group = "network"
            # The Windows 11 network job also runs this offline profile on MXC.
            if name == "linux-desktop.toml" and system == "windows" and suite == "network":
                group = "network"
            if suite != group:
                continue
            expected, owners = expected_fields(document, profile, system)
            yield {
                "expected_route": route_for(expected),
                "owners": sorted(owners),
                "operation": f"{name}#{selection or '@default'}",
                "profile": profile,
                "document": digest(path),
                "fields": sorted({field for row in ancestors(document, profile)
                                  for field in fields(row) if applicable(field, system)}),
                "owner_fields": sorted({field for owner in owners
                                        for field in fields(document["ceilings"][owner])
                                        if applicable(field, system)}),
            }


def architecture():
    machine = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)


def build(cli):
    return {"revision": revision(), "binary": digest(cli), "os": PLATFORM,
            "architecture": architecture(), "language": "CLI", "package": "cageforge-cli"}


def applicable(field, system):
    return not field.startswith("platforms.") or field.split(".")[1] == system


def ancestors(document, selected):
    visited = set()

    def visit(name):
        if name in visited:
            return
        visited.add(name)
        profile = document["profiles"][name]
        for parent in profile.get("inherits", []):
            yield from visit(parent)
        yield profile

    yield from visit(selected)


def route_for(values):
    if values["network.mode"] == "disabled":
        return "Offline"
    if (values["network.domain_mode"] == "enabled" and values["network.local_network_access"] == "allow"
            and not values["network.domains"]):
        return "Direct"
    return "Proxy"


def expected_fields(document, selected, system):
    """Read independent expectations from the actual staged file, including replacements."""
    values = {"network.mode": "disabled", "network.domain_mode": "enabled", "network.domains": [],
              "gui.mode": None,
              "network_limits.bytes": None, "network_limits.connections": None,
              "network.local_network_access": "deny", "filesystem.temp": "disabled", "approval.mode": "disabled"}
    owners = set()
    for profile in ancestors(document, selected):
        if "ceiling" in profile:
            owners.add(profile["ceiling"])
        for row in [profile, profile.get("platforms", {}).get(system, {})]:
            for key in values:
                group, field = key.split(".")
                if field in row.get(group, {}):
                    values[key] = row[group][field]
    return values, owners


def verify_preview(text, document, profile, system=PLATFORM):
    selected = profile or document["default_profile"]
    match = re.search(r'^Source\s+TOML profile "([^"]+)"', text, re.MULTILINE)
    if not match or match[1] != selected:
        raise ValueError(f"Expected preview of {selected}")
    expected, owners = expected_fields(document, selected, system)
    for key, label in [("network.mode", "Network"), ("filesystem.temp", "Temp"), ("approval.mode", "Approval")]:
        observed = re.search(rf"^{label}\s+(\w+)", text, re.MULTILINE)
        if not observed or observed[1].casefold() != expected[key].replace("-", ""):
            raise ValueError(f"{selected}: {key} must be {expected[key]}, got {observed and observed[1]}")
    display = re.search(r"^Private display\s+(\w+)", text, re.MULTILINE)
    if system != "linux" and display:
        raise ValueError(f"{selected}: unexpected private display on {system}")
    if expected["gui.mode"] is not None and (not display or display[1] != expected["gui.mode"]):
        raise ValueError(f"{selected}: expected gui.mode = {expected['gui.mode']}")
    for owner in owners:
        if not re.search(rf'^Ceiling\s+"{re.escape(owner)}(?:\.platforms\.{system})?"$', text, re.MULTILINE):
            raise ValueError(f"{selected}: missing owner limit {owner}")
    # Compare the final allowance, not a matching number in a requested
    # policy or a single owner layer.
    for field, label in [("bytes", "Proxy bytes"), ("connections", "Connections")]:
        key = "network_limits." + field
        values = [expected[key]] if expected[key] is not None else []
        for owner in owners:
            base = document.get("ceilings", {}).get(owner, {})
            for layer in [base, base.get("platforms", {}).get(system, {})]:
                if field in layer.get("network_limits", {}):
                    values.append(layer["network_limits"][field])
        if values:
            view = text.partition("Effective policy (all ceilings apply)")[2] if owners else text
            observed = re.search(rf"^  {label}\s+(\d+)", view, re.MULTILINE)
            if not observed or int(observed[1]) != min(values):
                raise ValueError(f"{selected}: expected effective {key} = {min(values)}")
    route = re.search(r"^Network route (\w+)", text, re.MULTILINE)
    if not route or route[1] != route_for(expected):
        raise ValueError(f"{selected}: expected {route_for(expected)}, got {route and route[1]}")
    return {"selected": selected, "mode": route[1]}


def desktop_denial(report, system):
    """Keep the reason shared by check and run, without recording paths or command arguments."""
    expected = DESKTOP_CONTROL_DENIALS.get(system)
    if (not expected or report.get("stage") != "prepare" or report.get("category") != "unsupported"
            or any(report.get(key) != value for key, value in expected.items())):
        raise ValueError(f"Unexpected linux-desktop.toml denial on {system}: {report}")
    return {key: report[key] for key in expected}


def preview(cli, cwd, config, command=(), profile=None, backend=None, *, denied=False, env=None):
    """Use the same argv and selected backend as run. Check never approves a request."""
    args = ["--config", config]
    if profile:
        args += ["--profile", profile]
    if backend:
        args += ["--windows-backend", backend]
    if command:
        args += ["--", *command]
    document = tomllib.loads(config.read_text(encoding="utf-8"))
    result = {}
    for action in ["explain", "check"]:
        output = subprocess.run(
            [cli, "--color", "never", "--diagnostic-format", "json", action, *args],
            cwd=cwd, text=True, capture_output=True, errors="replace", timeout=90, env=env,
            stdin=subprocess.DEVNULL,
        )
        if output.returncode:
            assert denied and output.returncode == 2, (action, config, output)
            report = json.loads(output.stderr)
            if config.name == "linux-desktop.toml":
                assert action == "check", output
                result["denial"] = desktop_denial(report, PLATFORM)
            result[action] = report["code"]
            continue
        if action == "check":
            assert not denied and "native preparation" in output.stdout, output
        else:
            result.update(verify_preview(output.stdout, document, profile, PLATFORM))
            if PLATFORM == "windows":
                result["backend"] = re.search(r"Windows backend\s+(\w+)", output.stdout)[1].lower()
                if backend in ("acl", "mxc"):
                    assert result["backend"] == backend, output
        result[action] = "passed"
    result.setdefault("backend", backend or {"linux": "linux", "macos": "seatbelt"}.get(PLATFORM))
    return result


def record(rows, name, selected, review, outcome=None):
    assert review.get("backend"), (name, selected, review)
    operation = f"{name}#{selected or '@default'}"
    if outcome is not None:
        assert review["check"] == outcome["code"], (operation, review, outcome)
        if name == "linux-desktop.toml":
            assert review["denial"] == desktop_denial(outcome, PLATFORM), outcome
    rows.append({
        "operation": operation, "test": "build-profile.py" if name == "build.toml" else "config-examples.py",
        **review, "stage": "run" if outcome is None else outcome["stage"],
        "outcome": "passed" if outcome is None else "expected-denial",
    })


def manual_results(documents, backend, scenario, *, denied=()):
    """Record the raw exports, before replacing the destination for the local proxy test."""
    return [
        {"name": name, "document": hashlib.sha256(data).hexdigest(), "backend": backend,
         "scenario": scenario, "outcome": "expected-denial" if name in denied else "passed"}
        for name, data in sorted(documents.items())
    ]


def manual_sources():
    directory = ROOT / "crates/cageforge-config/templates"
    sources = {path.stem: path.read_bytes() for path in directory.glob("*.toml")}
    if not sources:
        raise ValueError(f"No manual examples in {directory}")
    return sources


def expected_manual(system, suite):
    if suite == "build":
        return []
    sources = manual_sources()
    # Every new template needs native coverage. The read-only control runs in both suites.
    network_names = {"network", "gateway", "network-cidr", "read-only"}
    if missing := network_names - sources.keys():
        raise ValueError(f"Missing manual examples for network checks: {sorted(missing)}")
    network = {name: sources[name] for name in network_names}
    files = {name: data for name, data in sources.items() if name not in network or name == "read-only"}
    backend = {"windows": "acl", "linux": "linux", "macos": "seatbelt"}[system]
    if suite == "manual":
        return manual_results(files, backend, "files") + manual_results(network, backend, "network")
    if suite == "offline":
        return manual_results(files, backend, "files")
    # Windows runs the offline suite on Server and the network suite on Windows 11.
    rows = manual_results(files, "mxc", "files", denied={"read-write"}) if system == "windows" else []
    for engine in (("acl", "mxc") if system == "windows" else (backend,)):
        rows.extend(manual_results(network, engine, "network"))
    return rows


def validate(report, cli, suite):
    validate_report(report, suite, build(cli))


def validate_report(report, suite, expected_build):
    system = expected_build["os"]
    if report.get("suite") != suite or report.get("build") != expected_build:
        raise ValueError(f"Wrong build or suite for {suite}")
    if report.get("documentation") != readme_examples.expected(system, suite):
        raise ValueError(f"Missing, stale or failed CLI README examples for {system} {suite}")
    if report.get("manual") != expected_manual(system, suite):
        raise ValueError(f"Missing, stale or failed manual examples for {system} {suite}")
    expected = list(inventory(suite, system))
    if not expected or report.get("inventory") != expected:
        raise ValueError(f"Stale TOML inventory for {suite}")
    records = report.get("results", [])
    operations = {item["operation"]: item for item in expected}
    observed = {row["operation"] for row in records}
    if observed != operations.keys():
        raise ValueError(f"Unexpected or missing profiles in {suite}: {sorted(observed ^ operations.keys())}")
    for row in records:
        op = row["operation"]
        backend = row.get("backend")
        if backend not in {"windows": {"acl", "mxc"}, "linux": {"linux"}, "macos": {"seatbelt"}}[system]:
            raise ValueError(f"{op}: invalid backend {backend}")
        if op.endswith(("#acl-proxy", "#mxc-proxy")) and not op.endswith(f"#{backend}-proxy"):
            raise ValueError(f"{op}: wrong backend {backend}")
        if op.startswith("platform-targets-windows.toml#"):
            if (row["outcome"] != "expected-denial" or row["check"] == "passed"
                    or row["stage"] != "prepare"
                    or (backend == "mxc") != (row["check"] == "windows_mxc_glob_unsupported")):
                raise ValueError(f"{op}: expected a typed platform rejection")
        elif (op == "local-ipc-platforms.toml#@default" and system == "linux"
              and row.get("outcome") == "expected-denial" and row.get("stage") == "prepare"
              and row.get("check") == "linux_offline_unix_socket_unavailable"):
            # Kernel support for this facility has its own mandatory ABI 9 job.
            continue
        else:
            desktop = op == "linux-desktop.toml#@default"
            denial = DESKTOP_CONTROL_DENIALS["linux"] if desktop and system == "linux" else None
            if desktop and system == "windows" and backend != ("mxc" if suite == "network" else "acl"):
                raise ValueError(f"{op}: wrong backend {backend}")
            expected_check = denial["code"] if denial else "passed"
            expected_outcome = "expected-denial" if denial else "passed"
            if (row.get("selected") != operations[op]["profile"] or row.get("mode") != operations[op]["expected_route"]
                    or row.get("outcome") != expected_outcome or row.get("stage") != ("prepare" if denial else "run")
                    or row.get("denial") != denial
                    or row.get("check") != expected_check or row.get("explain") != "passed"):
                raise ValueError(f"{op}: incomplete native scenario")


def save(cli, suite, rows, documentation, *, manual=()):
    report = {"suite": suite, "build": build(cli), "inventory": list(inventory(suite)),
              "documentation": documentation, "manual": list(manual), "results": rows}
    validate(report, cli, suite)
    default = ROOT / ("target/api-coverage" if os.getenv("CAGEFORGE_SOURCE_ROOT") else "target/cli-evidence")
    directory = Path(os.environ.get("CAGEFORGE_CLI_EVIDENCE_DIR", default))
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"cli-{PLATFORM}-{architecture()}-{suite}.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    validate(json.loads(path.read_text(encoding="utf-8")), cli, suite)
    print(f"{suite}: validated {len(report['inventory'])} TOML scenarios in {path}", flush=True)


def field_coverage(manifest, checks, passed):
    """Join the parser's actual schema traversal to completed behavior tests."""
    structural = "schema_fields_have_a_valid_example_and_reject_a_mistyped_value"
    if structural not in passed:
        raise ValueError(f"TOML evidence missing Rust test {structural}")
    behavior = {}
    for test, fields_for_test in manifest.items():
        if not fields_for_test or test == structural or test not in passed:
            raise ValueError(f"TOML behavior test missing or incomplete: {test} {fields_for_test}")
        for field in fields_for_test:
            if field in behavior:
                raise ValueError(f"TOML field assigned twice: {field}")
            behavior[field] = test
    if not checks or checks.keys() != behavior.keys():
        raise ValueError(f"Unclassified or removed TOML fields: {sorted(checks.keys() ^ behavior.keys())}")
    results = []
    for field, check in sorted(checks.items()):
        if check.get("schema") != "rejected" or check.get("parser") != "rejected":
            raise ValueError(f"{field}: expected schema and parser rejection, got {check}")
        relative = Path(check["example"])
        if relative.is_absolute() or ".." in relative.parts or relative.suffix != ".toml":
            raise ValueError(f"{field}: expected a local TOML example")
        example = EXAMPLES / relative
        document = tomllib.loads(example.read_text(encoding="utf-8"))
        keys = check["pointer"].split("/")[1:]
        if not keys or keys[-1] != field.split(".")[-1]:
            raise ValueError(f"{field}: invalid example pointer {check['pointer']}")
        for key in keys:
            key = key.replace("~1", "/").replace("~0", "~")
            document = document[int(key)] if isinstance(document, list) else document[key]
        results.append({"id": field, "test": behavior[field], "negative_test": structural,
                        **check, "document": digest(example), "result": "passed"})
    return results


if __name__ == "__main__":
    if sys.argv[1:] == ["--revision"]:
        print(revision())
    elif len(sys.argv) == 1:
        for system in ("linux", "macos", "windows"):
            for suite in ("offline", "network", "build"):
                for item in inventory(suite, system):
                    print(system, suite, item["operation"], item["profile"])
    else:
        binary, group, artifact = sys.argv[1:]
        validate(json.loads(Path(artifact).read_text(encoding="utf-8")), Path(binary), group)
