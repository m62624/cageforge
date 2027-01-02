#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile README snippets in the independent JVM consumers and bind evidence to their JAR."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import textwrap
from dataclasses import dataclass
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "crates/bindings/cageforge-java"
SMOKE = SOURCE / "jvm/smoke/src/main"
FIXTURES = ROOT / "crates/cageforge-config/examples"
PROFILE = FIXTURES / "permission-ceiling.toml"
DOCUMENTS = (
    "search.toml",
    "network-gateway.toml",
    "linux-desktop.toml",
    "permission-on-demand.toml",
    "permission-ceiling-shared.toml",
    PROFILE.name,
)
JAVA = "java"
KOTLIN = "kotlin"
LANGUAGES = [JAVA, KOTLIN]
README = "ai.cageforge.readme."
EXAMPLES = "ai.cageforge.examples."


@dataclass(frozen=True)
class Case:
    language: str
    operation: str
    source: str
    sha256: str
    entry: str
    output: str


# The README supplies the application code. These wrappers supply only its
# host context, decisions and postconditions. Installer must find a ready ACL
# backend in the Windows suite, never install during the documentation test.
HOSTS = {
    "setup": """
        public class ReadmeSetup {
            public static void main(String[] args) {
                var status = WindowsSetup.status(WindowsBackendMode.ACL, false);
                if (status.getState() != WindowsSetupState.READY || status.getInstallTarget() != null) {
                    throw new AssertionError("Prepare ACL first");
                }
                Installer.ensureSetup(WindowsBackendMode.ACL, false);
                System.out.println("ready");
            }
        }
    """,
    "approve": """
        import ai.cageforge.*;
        import java.nio.file.Path;
        import java.util.List;
        public class Approve {
            static boolean yes;
            static boolean confirm(SessionRequest request) {
                if (request.getChanges().isEmpty()) throw new AssertionError("Empty approval");
                return yes;
            }
            public static void main(String[] args) {
                yes = args[0].equals("approve");
                Path reports = Path.of("reports").toAbsolutePath();
                try (var sandbox = Cageforge.fromTomlFile(Path.of("work", "permission-on-demand.toml"));
                     var session = sandbox.start()) {
                    %s
                    var tool = WindowsSetup.isSupported() ? "C:\\\\Windows\\\\System32\\\\findstr.exe" : "/usr/bin/grep";
                    var output = session.command(List.of(tool, "error", reports.resolve("job.log").toString())).output();
                    boolean allowed = output.getExitCode() == 0;
                    var text = new String(output.getStdout(), java.nio.charset.StandardCharsets.UTF_8).strip();
                    if (allowed != yes || !text.equals(yes ? "error missing report" : "")) throw new AssertionError();
                    System.out.println(allowed ? "approved" : "declined");
                }
            }
        }
    """,
    "policy": """
        import ai.cageforge.*;
        import java.nio.file.Path;
        public class Policy {
            public static void main(String[] args) {
                %s
                Cageforge.checkToml(policy, null, new RuntimeContext());
            }
        }
    """,
}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def discover(output: Path | None = None) -> list[Case]:
    document = (SOURCE / "README.md").read_text(encoding="utf-8")
    blocks = {}
    for section in re.split(r"^## ", document, flags=re.MULTILINE):
        title, _, text = section.partition("\n")
        for language, source in re.findall(
            r"^```(java|kotlin|kt)\n(.*?)^```$", text, re.MULTILINE | re.DOTALL
        ):
            key = (title, KOTLIN if language == "kt" else language)
            if key in blocks:
                raise SystemExit(f"Duplicate JVM README block {key}")
            blocks[key] = source
    cases = []

    def save(language, title, file, operation, expected, wrap=lambda source: source):
        key = (title, language)
        if key not in blocks:
            raise SystemExit(f"Missing JVM README block {key}")
        source = blocks.pop(key)
        if output:
            extension = ".java" if language == JAVA else ".kt"
            path = output / language / (file + extension)
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text(
                "package ai.cageforge.readme"
                + (";" if language == JAVA else "")
                + "\n"
                + wrap(source),
                encoding="utf-8",
            )
        entry = README + file + ("Kt" if language == KOTLIN else "")
        cases.append(
            Case(
                language,
                operation,
                "README.md#" + title,
                digest(source.encode()),
                entry,
                expected,
            )
        )

    # The install block is Gradle configuration, not a Kotlin main. Verify its
    # coordinate separately from the native program results.
    install = blocks.pop(("Install", KOTLIN), "")
    if (
        'implementation("io.github.m62624:cageforge-java:$cageforgeVersion")'
        not in install
        or "mavenCentral()" not in install
    ):
        raise SystemExit("Missing JVM installation coordinate")
    save(
        JAVA,
        "Check Windows setup",
        "ReadmeSetup",
        "setup",
        "ready",
        lambda body: body + textwrap.dedent(HOSTS["setup"]),
    )
    save(
        KOTLIN,
        "Check Windows setup",
        "Setup",
        "setup",
        "ready",
        lambda body: body + '\nfun main() { showSetup(); println("ready") }\n',
    )
    save(
        JAVA,
        "Change Windows ACL cleanup",
        "ReadmeMaintenance",
        "maintenance",
        "14 1024",
        lambda body: (
            "import ai.cageforge.WindowsSetup;\npublic class ReadmeMaintenance {\n"
            "    public static void main(String[] args) {\n"
            + textwrap.indent(body, "        ") + "    }\n}\n"
        ),
    )
    save(
        KOTLIN,
        "Change Windows ACL cleanup",
        "Maintenance",
        "maintenance",
        "14 1024",
        lambda body: (
            "import ai.cageforge.WindowsSetup\nfun main() {\n"
            + textwrap.indent(body, "    ") + "}\n"
        ),
    )
    matches = "2:ready\n3:done"
    save(JAVA, "Run a profile from Java", "Search", "read", matches)
    save(
        KOTLIN,
        "Set the path base in Kotlin",
        "SearchLog",
        "read",
        matches,
    )
    save(
        JAVA,
        "Select paths",
        "Policy",
        "policy",
        "Edit the project offline",
        lambda body: textwrap.dedent(HOSTS["policy"]) % body,
    )
    save(
        JAVA,
        "Approve access in Java or Kotlin",
        "Approve",
        "approve",
        "approved",
        lambda body: textwrap.dedent(HOSTS["approve"]) % body,
    )
    approved = cases[-1]
    cases.append(
        Case(
            JAVA,
            "decline",
            approved.source,
            approved.sha256,
            approved.entry,
            "declined",
        )
    )
    if blocks:
        raise SystemExit(f"Unclassified JVM README blocks {sorted(blocks)}")

    directory = SOURCE / "examples"
    examples = {
        p.relative_to(directory).as_posix(): p
        for p in directory.rglob("*")
        if p.suffix in {".java", ".kt"}
    }
    if sorted(examples) != ["SessionPolicy.java", "SessionPolicy.kt"]:
        raise SystemExit(f"Classify JVM examples {sorted(examples)}")
    for name, path in sorted(examples.items()):
        language = JAVA if name.endswith(".java") else KOTLIN
        entry = EXAMPLES + ("SessionPolicy" if language == JAVA else "SessionPolicyKt")
        cases.append(
            Case(
                language,
                "session-policy",
                name,
                digest(path.read_bytes()),
                entry,
                f"{language}-session-policy=ok",
            )
        )
    return cases


def revision() -> str:
    value = os.environ.get("CAGEFORGE_REVISION")
    if not value:
        value = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise SystemExit("Expected a full JVM source revision")
    return value


def report(cases, language, target, backend, jar, binary_hash):
    return expected_report(
        cases,
        language,
        target,
        backend,
        jar.name,
        digest(jar.read_bytes()),
        binary_hash,
        revision(),
    )


def expected_report(
    cases: list[Case],
    language: str,
    target: str,
    backend: str,
    package_name: str,
    package_hash: str,
    binary_hash: str,
    revision_hash: str,
) -> dict:
    """Recompute the exact input and result set on the consumer and aggregate runners."""
    windows = target.startswith("windows-")
    engines = (
        ["acl", "mxc"]
        if windows and backend == "mxc"
        else ["acl"]
        if windows
        else [backend]
    )
    consumer = (
        SMOKE
        / language
        / "ai/cageforge/smoke"
        / ("RuntimeContract.java" if language == JAVA else "CommandContract.kt")
    )
    return {
        "language": language,
        "target": target,
        "backend": backend,
        "revision": revision_hash,
        "package": package_name,
        "sha256": package_hash,
        "fixture": PROFILE.name,
        "fixture_sha256": digest(PROFILE.read_bytes()),
        "documents": {
            name: digest((FIXTURES / name).read_bytes()) for name in DOCUMENTS
        },
        "examples": [
            {
                "operation": case.operation,
                "source": case.source,
                "sha256": case.sha256,
                "status": "passed",
            }
            for case in sorted(cases, key=lambda case: case.operation)
            if case.language == language and (case.operation not in {"setup", "maintenance"} or windows)
        ],
        "runtime": [
            {
                "backend": engine,
                "process_sha256": binary_hash,
                "consumer_sha256": digest(consumer.read_bytes()),
                "operations": [
                    f"{language}-{op}"
                    for op in (
                        "preflight-effective",
                        "gateway-timeout",
                        "linux-gui",
                        "command-options",
                        "timeout",
                        "permission-lifetime",
                        "close-retry",
                    )
                ],
            }
            for engine in engines
        ],
    }


def generate(output: Path, jar: Path, binary: Path, cases: list[Case]) -> None:
    # The snippets compiled from this checkout must match the guide shipped in the JAR.
    with ZipFile(jar) as package:
        if package.read("META-INF/README.md") != (SOURCE / "README.md").read_bytes():
            raise SystemExit("JVM README does not match the JAR")
    resources = output / "resources"
    resources.mkdir(parents=True, exist_ok=True)
    for fixture in DOCUMENTS:
        (resources / fixture).write_bytes((FIXTURES / fixture).read_bytes())
    binary_hash = digest(binary.read_bytes())
    lines = [
        f"package.sha256={digest(jar.read_bytes())}",
        f"process.sha256={binary_hash}",
    ]
    for case in cases:
        # java.util.Properties loads the escaped newline as part of the value.
        marker = case.output.replace("\n", "\\n")
        lines.append(f"{case.language}.{case.operation}={case.entry}|{marker}")
    for platform, backend in (
        ("windows", "acl"),
        ("windows", "mxc"),
        ("linux", "linux"),
        ("macos", "macos"),
    ):
        for language in LANGUAGES:
            payload = report(
                cases, language, platform + "-ARCH", backend, jar, binary_hash
            )
            # Emit only input metadata. The native harness assembles its own
            # result after observing each exit, marker and set of assertions.
            runtime = payload.pop("runtime")[-1]
            examples = payload.pop("examples")
            lines.append(
                f"header.{language}.{backend}=" + json.dumps(payload, sort_keys=True)
            )
            lines.append(
                f"runtime.{language}.{backend}=" + json.dumps(runtime, sort_keys=True)
            )
            if backend == "acl":
                for example in examples:
                    example.pop("status")
                    lines.append(
                        f"source.{language}.{example['operation']}="
                        + json.dumps(example, sort_keys=True)
                    )
    (resources / "examples.properties").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )


def verify_backend(received: dict, target: str, expected: str) -> None:
    platform = target.split("-")[0]
    if expected not in ({"acl", "mxc"} if platform == "windows" else {platform}):
        raise ValueError(
            f"Unspecified or incompatible JVM backend for {target}: {expected!r}"
        )
    engines = ["acl", "mxc"] if expected == "mxc" else [expected]
    actual = [run["backend"] for run in received["runtime"]]
    if received["backend"] != expected or actual != engines:
        raise ValueError(
            f"{received['language']} {target} runtime: expected {expected}/{engines}, "
            f"got {received['backend']}/{actual}"
        )


def check_backend_fixtures() -> None:
    # The independently selected machine determines which engines must run.
    # Both language reports can agree and still omit a required MXC launch.
    target = "windows-aarch64"
    acl, mxc = {"backend": "acl"}, {"backend": "mxc"}
    for language in LANGUAGES:
        valid = {"language": language, "backend": "mxc", "runtime": [acl, mxc]}
        verify_backend(valid, target, "mxc")
        for changed in (
            {"backend": "acl", "runtime": [acl]},
            {"runtime": [acl, acl]},
            {"runtime": [mxc]},
            {"runtime": []},
        ):
            try:
                verify_backend({**valid, **changed}, target, "mxc")
            except ValueError:
                continue
            raise AssertionError(
                f"{language} accepted incomplete MXC evidence {changed}"
            )


def verify(args, cases):
    text = args.verify.read_text(encoding="utf-8")
    reports = [
        json.loads(line)
        for line in text.splitlines()
        if line.startswith('{"backend":') and '"language":' in line
    ]
    if sorted(r["language"] for r in reports) != LANGUAGES:
        raise SystemExit("Missing or duplicate JVM consumer reports")
    target = args.target or os.environ.get("CAGEFORGE_JVM_EXPECTED_TARGET", "")
    if not re.fullmatch(r"(linux|macos|windows)-(x86_64|aarch64)", target):
        raise SystemExit("Expected --target or CAGEFORGE_JVM_EXPECTED_TARGET")
    platform, architecture = target.split("-")
    backend = args.expected_backend or platform
    for received in reports:
        verify_backend(received, target, backend)
        expected = report(
            cases,
            received["language"],
            target,
            backend,
            args.jar,
            digest(args.process.read_bytes()),
        )
        if received != expected:
            raise SystemExit(
                f"JVM consumer mismatch: expected {expected}, received {received}"
            )

    if args.evidence_dir:
        args.evidence_dir.mkdir(parents=True, exist_ok=True)
        for received in reports:
            language = received["language"]
            record = {
                "id": f"{language}-native",
                "os": platform,
                "architecture": architecture,
                "status": "passed",
                **received,
            }
            (args.evidence_dir / f"{language}-native-{target}.json").write_text(
                json.dumps(record, sort_keys=True) + "\n", encoding="utf-8"
            )
    print(f"Java and Kotlin reports verified for {target}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--discover", action="store_true")
    mode.add_argument("--generate", type=Path)
    mode.add_argument("--verify", type=Path, metavar="SMOKE_LOG")
    parser.add_argument("--target")
    parser.add_argument(
        "--expected-backend",
        default=os.environ.get("CAGEFORGE_JVM_EXPECTED_BACKEND", ""),
        help="On Windows select acl for Server or mxc for an MXC-capable host.",
    )
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--jar", type=Path)
    parser.add_argument("--process", type=Path)
    args = parser.parse_args()
    cases = discover(args.generate)
    if args.discover:
        check_backend_fixtures()
        print(json.dumps(sorted(f"{c.language}.{c.operation}" for c in cases)))
        return
    if not args.jar or not args.process:
        parser.error(
            "--jar and --process are required to bind JVM results to artifacts"
        )
    if args.generate:
        generate(args.generate, args.jar, args.process, cases)
    else:
        verify(args, cases)


if __name__ == "__main__":
    main()
