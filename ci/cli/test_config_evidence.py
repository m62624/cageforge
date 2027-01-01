# SPDX-License-Identifier: Apache-2.0
"""Offline negative tests for the CLI's per-suite evidence validator."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import runpy
import tomllib
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import config_evidence as evidence

GATE = runpy.run_path(str(Path(__file__).with_name("check-evidence.py")))


class EvidenceChecks(unittest.TestCase):
    def report(self, group="offline"):
        # Only validator tests use artificial results. They write no artifacts.
        binary = Path(__file__)
        inventory = list(evidence.inventory(group))
        rows = []
        for item in inventory:
            backend = {"macos": "seatbelt", "linux": "linux", "windows": "acl"}[evidence.PLATFORM]
            review = {"backend": backend, "selected": item["profile"], "mode": item["expected_route"],
                      "check": "passed", "explain": "passed"}
            if item["profile"] == "mxc-proxy":
                review["backend"] = "mxc"
            denial = None
            if item["operation"].startswith("platform-targets-windows.toml#"):
                review["check"] = "backend_unsupported_capability"
                denial = {"code": review["check"], "stage": "prepare"}
            if item["operation"] == "linux-desktop.toml#@default":
                if evidence.PLATFORM == "linux":
                    reason = {"code": "linux_gui_unavailable", "operation": "prepare_display"}
                    review.update(check=reason["code"], denial=reason)
                    denial = dict(reason, stage="prepare", category="unsupported")
                elif evidence.PLATFORM == "windows" and group == "network":
                    review["backend"] = "mxc"
            name, profile = item["operation"].split("#")
            evidence.record(rows, name, None if profile == "@default" else profile, review, denial)
        report = {"build": evidence.build(binary), "inventory": inventory,
                  "documentation": evidence.readme_examples.expected(evidence.PLATFORM, group),
                  "manual": evidence.expected_manual(evidence.PLATFORM, group),
                  "results": rows, "suite": group}
        evidence.validate(report, binary, group)
        return report

    def test_manual_exports_require_the_source_and_native_result_for_each_backend(self):
        for system in ("linux", "macos", "windows"):
            with patch.object(evidence, "PLATFORM", system):
                for suite in ("offline", "network"):
                    report = self.report(suite)
                    rows = report["manual"]
                    cidr = [r["backend"] for r in rows if r["name"] == "network-cidr"]
                    if suite == "network":
                        self.assertEqual(cidr, {"windows": ["acl", "mxc"], "linux": ["linux"],
                                                "macos": ["seatbelt"]}[system])
                    else:
                        self.assertEqual(cidr, [])
                    for key in ("name", "document", "backend", "scenario", "outcome"):
                        invalid = copy.deepcopy(report)
                        invalid["manual"][0][key] = "invalid"
                        with self.assertRaisesRegex(ValueError, "manual examples"):
                            evidence.validate(invalid, Path(__file__), suite)
                    if system == "windows" and suite == "network":
                        self.assertEqual({r["name"] for r in rows if r["backend"] == "mxc"
                                          and r["outcome"] == "expected-denial"}, {"read-write"})
                    rows.pop()
                    with self.assertRaisesRegex(ValueError, "manual examples"):
                        evidence.validate(report, Path(__file__), suite)

    def test_new_manual_example_requires_native_evidence_on_each_backend(self):
        sources = evidence.manual_sources()
        report = self.report()
        with TemporaryDirectory() as directory, patch.object(evidence, "ROOT", Path(directory)):
            templates = Path(directory) / "crates/cageforge-config/templates"
            templates.mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, "No manual examples"):
                evidence.manual_sources()
            for name, data in sources.items():
                (templates / f"{name}.toml").write_bytes(data)
            (templates / "extra.toml").write_bytes(sources["read-only"])
            with self.assertRaisesRegex(ValueError, "manual examples"):
                evidence.validate_report(report, "offline", report["build"])
            for system, backend in (("linux", "linux"), ("macos", "seatbelt"), ("windows", "acl")):
                offline = evidence.expected_manual(system, "offline")
                network = evidence.expected_manual(system, "network")
                compact = evidence.expected_manual(system, "manual")
                self.assertEqual(compact, offline + [r for r in network if r["backend"] == backend])
                engines = {r["backend"] for r in offline + network if r["name"] == "extra"}
                self.assertEqual(engines, {"acl", "mxc"} if system == "windows" else {backend})
            (templates / "gateway.toml").unlink()
            with self.assertRaisesRegex(ValueError, "gateway"):
                evidence.expected_manual("windows", "manual")

    def test_doctor_warnings_do_not_hide_the_only_failure(self):
        failure_report = runpy.run_path(str(Path(__file__).with_name("config-examples.py")))["failure_report"]
        warning = {"code": "cli_stale_path", "severity": "warning", "message": "Open a new terminal."}
        failure = {"code": "windows_setup_missing", "severity": "error", "hint": "Run setup install."}

        def read(*reports, action="doctor"):
            return failure_report(action, "".join(json.dumps(report) + "\n" for report in reports))

        self.assertEqual(read(failure), failure)
        self.assertEqual(read(warning, dict(warning, code="cli_duplicate"), failure), failure)
        for reports in [(), (warning,), (failure, warning), (failure, failure),
                        (dict(warning, code="unexpected"), failure), (dict(warning, message=""), failure)]:
            with self.subTest(reports=reports), self.assertRaises(AssertionError):
                read(*reports)
        for action in ("run", "check", "explain"):
            with self.subTest(action=action), self.assertRaises(AssertionError):
                read(warning, failure, action=action)
        with self.assertRaises(json.JSONDecodeError):
            failure_report("doctor", "unexpected output\n" + json.dumps(failure))

    def test_child_denial_is_distinct_from_cli_warnings_and_errors(self):
        denied = runpy.run_path(str(Path(__file__).with_name("config-examples.py")))["expect_child_denial"]
        warning = {"code": "windows_legacy_acl", "severity": "warning", "message": "ACL notice"}
        failure = {"code": "windows_filesystem_planning", "severity": "error"}

        def run(*reports, backend="acl", status=1, stdout="", stderr="Cannot open file"):
            def invoke(flag, path, separator, command):
                self.assertEqual((flag, separator, command), ("--diagnostic-file", "--", "reader"))
                if reports:
                    path.write_text("\n".join(map(json.dumps, reports)), encoding="utf-8")
                return CompletedProcess([command], status, stdout, stderr)

            denied(invoke, backend, "reader")

        run(warning)
        run(backend="mxc", status=2)
        for reports, options in [
            ([failure], {}), ([warning, failure], {}), ([warning], {"backend": "mxc"}),
            ([dict(warning, code="other")], {}), ([dict(warning, severity="error")], {}),
            ([], {"status": 0}), ([], {"stdout": "private"}), ([], {"stderr": ""}),
            ([], {"stderr": "cageforge-cli: warning: could not write diagnostic file"}),
        ]:
            with self.subTest(reports=reports, options=options):
                with self.assertRaises((AssertionError, json.JSONDecodeError)):
                    run(*reports, **options)

    def test_desktop_example_requires_the_target_specific_result(self):
        file = "linux-desktop.toml"
        document = tomllib.loads((evidence.EXAMPLES / file).read_text(encoding="utf-8"))
        summary = ('Source  TOML profile "desktop"\nTemp  Disabled\nNetwork  Disabled\n'
                   'Approval  Disabled\nNetwork route Offline\n')
        display = "Private display  auto (Wayland and X11 where available)\n"
        for system, suite in (("linux", "offline"), ("macos", "offline"),
                              ("windows", "offline"), ("windows", "network")):
            with self.subTest(system=system, suite=suite), patch.object(evidence, "PLATFORM", system):
                linux = system == "linux"
                evidence.verify_preview(summary + (display if linux else ""), document, None, system)
                with self.assertRaises(ValueError):
                    evidence.verify_preview(summary + ("" if linux else display), document, None, system)
                report = self.report(suite)
                row = next(r for r in report["results"] if r["operation"] == file + "#@default")
                failures = {"check": "passed" if linux else "linux_gui_unavailable",
                            "stage": "run" if linux else "prepare", "outcome": "skipped",
                            "explain": "failed", "mode": "Proxy", "selected": "other", "denial": {}}
                if system == "windows":
                    failures["backend"] = "mxc" if suite == "offline" else "acl"
                    failures["check"] = "windows_unsupported_capability"
                for key, value in failures.items():
                    with patch.dict(row, {key: value}), self.assertRaisesRegex(ValueError, file):
                        evidence.validate(report, Path(__file__), suite)
                report["results"].remove(row)
                with self.assertRaisesRegex(ValueError, file):
                    evidence.validate(report, Path(__file__), suite)

    def test_desktop_controls_require_the_specific_reason(self):
        reasons = {
            "linux": {"code": "linux_gui_unavailable", "operation": "prepare_display"},
            "windows": {"code": "windows_unsupported_capability", "field": "local_ipc.windows_named_pipe_mode",
                        "resource": {"kind": "capability", "value": "network_windows_named_pipe_rules"}},
        }
        for system, reason in reasons.items():
            denial = dict(reason, stage="prepare", category="unsupported")
            self.assertEqual(evidence.desktop_denial(denial, system), reason)
            for field in denial:
                with self.subTest(system=system, field=field), self.assertRaisesRegex(ValueError, "linux-desktop"):
                    evidence.desktop_denial(dict(denial, **{field: "other"}), system)

    def test_missing_profile_even_if_another_profile_ran_twice(self):
        report = self.report()
        results = report["results"]
        index = next(i for i, row in enumerate(results) if row["operation"].endswith("#review"))
        results[index] = results[0]
        with self.assertRaisesRegex(ValueError, "permission-ceiling-shared.toml#review"):
            evidence.validate(report, Path(__file__), "offline")

    def test_empty_stale_substituted_and_skipped_results(self):
        for field in ("revision", "binary", "architecture"):
            report = self.report()
            report["build"][field] = "wrong"
            with self.assertRaisesRegex(ValueError, "Wrong build"):
                evidence.validate(report, Path(__file__), "offline")
        base = self.report()
        for change in (lambda r: r["results"].clear(), lambda r: r["inventory"].pop(),
                       lambda r: r["results"][0].update(outcome="skipped"),
                       lambda r: r["results"][0].update(mode="Direct"),
                       lambda r: r["results"][0].update(check="unavailable")):
            report = copy.deepcopy(base)
            change(report)
            with self.assertRaises(ValueError):
                evidence.validate(report, Path(__file__), "offline")

    @patch.object(evidence, "PLATFORM", "windows")
    def test_acl_cannot_claim_an_mxc_result(self):
        report = self.report("network")
        target = next(row for row in report["results"] if row["selected"] == "mxc-proxy")
        target["backend"] = "acl"
        with self.assertRaisesRegex(ValueError, "wrong backend"):
            evidence.validate(report, Path(__file__), "network")

    def test_first_search_requires_published_input_and_both_commands(self):
        examples = evidence.readme_examples
        text = (examples.ROOT / "README.md").read_text(encoding="utf-8")
        examples.first_blocks(text)
        for marker in ("findstr.exe", "/usr/bin/grep", "ready\ndone", "cageforge-cli doctor", "--windows-os-pipes", "--read ."):
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                examples.first_blocks(text.replace(marker, "stale"))

    def test_cli_readme_orphaned_stale_and_missing_blocks(self):
        examples = evidence.readme_examples
        text = examples.README.read_text(encoding="utf-8")
        self.assertIn("helpers", {row["id"] for row in examples.expected("linux", "offline")})
        for broken in [text + "\n```sh\ncageforge-cli new\n```\n", text.replace("mkdir out", "mkdir else"),
                       text.replace('"$PWD/reports/result.txt"', '$PWD/reports/result.txt'),
                       text.replace("helpers verify --directory", "helpers unknown --directory")]:
            with self.assertRaises(ValueError):
                examples.discover(broken)
        with patch.object(evidence, "PLATFORM", "linux"):
            for field in ["source", "backend", "result"]:
                report = self.report()
                report["documentation"][0][field] = "invalid"
                with self.assertRaisesRegex(ValueError, "CLI README"):
                    evidence.validate(report, Path(__file__), "offline")

    def test_linux_build_requires_the_unset_prefix_and_reviewed_command(self):
        examples = evidence.readme_examples
        text = examples.README.read_text(encoding="utf-8")
        self.assertEqual({row["id"] for row in examples.expected("linux", "build")}, {"https", "cold-build"})
        for source, replacement in (
            ("env -u CAGEFORGE_CONFIG cageforge-cli", "cageforge-cli"),
            ("env -u CAGEFORGE_CONFIG", "env -u OTHER"),
            ("--read /etc/alternatives", "--read /etc"),
            ("--net static.crates.io:443", "--net example.org:443"),
            ("$(rustc --print sysroot)", "$(other)"),
            ('"CARGO_HOME=$PWD/target/cargo-home"', 'CARGO_HOME=$PWD/target/cargo-home'),
            ('"$(rustc --print sysroot)"', "'$(rustc --print sysroot)'"),
            ("cargo build --workspace --locked'", "cargo build --workspace --locked && other'"),
        ):
            with self.subTest(source=source), self.assertRaises(ValueError):
                examples.discover(text.replace(source, replacement))

    def test_field_coverage_requires_schema_examples_and_observed_behavior(self):
        field = "RawGatewayConfig.dns_timeout_ms"
        manifest = {"gateway_timeout": [field]}
        checks = {field: {"example": "network-gateway.toml",
                          "pointer": "/profiles/gateway-base/network/gateway/dns_timeout_ms",
                          "parser": "rejected", "schema": "rejected"}}
        structural = "schema_fields_have_a_valid_example_and_reject_a_mistyped_value"
        passed = {structural, "gateway_timeout"}
        self.assertEqual(evidence.field_coverage(manifest, checks, passed)[0]["id"], field)
        for broken, observed in [({**checks, "RawGatewayConfig.new_field": {}}, passed),
                                 (checks, {structural}), (checks, {"gateway_timeout"}),
                                 ({field: {**checks[field], "parser": "ignored"}}, passed),
                                 ({field: {**checks[field], "schema": "ignored"}}, passed),
                                 ({field: {**checks[field], "pointer": "/wrong"}}, passed)]:
            with self.assertRaises(ValueError):
                evidence.field_coverage(manifest, broken, observed)

    @unittest.skipUnless(Path("/bin/echo").is_file(), "requires the Unix echo binary")
    def test_macos_runtime_tool_keeps_execute_mode_without_system_flags(self):
        stage = runpy.run_path(str(Path(__file__).with_name("config-examples.py")))["stage_macos_runtime"]
        with TemporaryDirectory() as folder, patch("shutil.copystat", side_effect=PermissionError("chflags")):
            tool = stage(Path(folder)) / "echo"
            self.assertFalse(tool.is_symlink())
            self.assertEqual(tool.read_bytes(), Path("/bin/echo").read_bytes())
            self.assertTrue(tool.stat().st_mode & 0o100)

    def test_os_readers_require_the_matching_shell_fixture(self):
        with TemporaryDirectory() as directory:
            crate = Path(directory)
            for kind in ["linux", "macos"]:
                text = (evidence.ROOT / f"crates/cageforge-{kind}/README.md").read_text(encoding="utf-8")
                readme = crate / "README.md"
                readme.write_text(text, encoding="utf-8")
                self.assertTrue(list(GATE["RUST"]["rust_blocks"](crate, kind)))
                for broken in [text.replace("private.txt", "missing.txt"), text + text]:
                    readme.write_text(broken, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "unclassified sh"):
                        list(GATE["RUST"]["rust_blocks"](crate, kind))

    @patch.object(evidence, "PLATFORM", "windows")
    def test_windows_readme_profiles_require_both_backends(self):
        report = self.report("network")
        rows = report["documentation"]
        self.assertEqual({(row["id"], row["backend"]) for row in rows}, {
            (scenario, backend) for scenario in ("windows-sort", "windows-proxy", "windows-cidr") for backend in ("acl", "mxc")
        })
        rows.pop()
        with self.assertRaisesRegex(ValueError, "CLI README"):
            evidence.validate(report, Path(__file__), "network")

    def test_unclassified_or_orphaned_facade_snippets_fail(self):
        docs = GATE["FACADE"]["facade_docs"]
        published = (docs.CRATE / "README.md").read_text(encoding="utf-8")
        for system in ["windows", "linux", "darwin"]:
            samples = docs.readme(published, system)
            self.assertIn("run_tool(", samples["command_options"]["code"])
            discovered = docs.discover(system)
            self.assertIn("helpers", discovered)
            self.assertEqual(discovered["journal"]["origin"], "src/journal.rs")
            self.assertIn("spawn_with_journal(", discovered["journal"]["code"])
            self.assertEqual("proxy" in samples, system == "windows")
            orphan = published + "\n### Unassigned\n\n```rust,ignore\nfn new_api() {}\n```\n"
            with self.assertRaisesRegex(ValueError, "Unclassified"):
                docs.readme(orphan, system)
            broken = published.replace("```rust,no_run", "```text", 1)
            with self.assertRaisesRegex(ValueError, "Missing"):
                docs.readme(broken, system)
            rows = docs.expected(system, "b" * 64)
            docs.validate(rows, system)
            with self.assertRaisesRegex(ValueError, "inconsistent"):
                docs.validate(rows[:-1], system)
            rows[0]["source"] = "wrong"
            with self.assertRaisesRegex(ValueError, "inconsistent"):
                docs.validate(rows, system)

    def test_facade_journal_requires_one_successful_exit(self):
        docs = GATE["FACADE"]["facade_docs"]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "trace.jsonl"
            for codes in ([], [7], [0, 0], [0]):
                with self.subTest(codes=codes):
                    events = [{"operation": "spawn_workload"}]
                    events.extend({"operation": "workload_exit", "exit_code": code} for code in codes)
                    path.write_text("".join(json.dumps({"event": event}) + "\n" for event in events),
                                    encoding="utf-8")
                    if codes == [0]:
                        docs.check_journal(path)
                    else:
                        with self.assertRaisesRegex(ValueError, "successful workload exit"):
                            docs.check_journal(path)

    def test_each_os_guide_has_standalone_facade_and_native_programs(self):
        rust = GATE["RUST"]
        for kind in ("linux", "macos", "windows"):
            with self.subTest(kind=kind):
                crate = evidence.ROOT / f"crates/cageforge-{kind}"
                programs = rust["binaries"](crate, kind)
                runs = {row[0] for row in rust["scenarios"](kind).values()}
                self.assertEqual(set(programs), runs - set(rust["DOCUMENTS"]["config"].values()))
                for name in ("guide_session", "guide_one_shot"):
                    self.assertIn("use cageforge::", programs[name])
                    self.assertIn("fn main()", programs[name])
                launch = "windows_offline" if kind == "windows" else f"{kind}_cat"
                self.assertIn(f"use cageforge_{kind}::", programs[launch])
                self.assertIn("fn main()", programs[launch])

    def test_native_windows_acceptance_requires_the_real_expected_backend(self):
        target = GATE["TARGETS"]["windows"]
        source = GATE["RUST"]
        examples = {}
        for kind in ["config", "windows"]:
            examples.update(source["binaries"](evidence.ROOT / f"crates/cageforge-{kind}", kind))
        results = []
        for name, (program, backend, output, _) in source["scenarios"]("windows").items():
            results.append({"id": name, "example": program, "backend": backend, "language": "rust",
                            "target": target, "os": "windows", "result": "passed", "binary": "a" * 64,
                            "source": hashlib.sha256(examples[program].encode()).hexdigest(),
                            "expected": output, "actual": output})
        report = {"target": target, "os": "windows", "revision": "test", "results": results}
        GATE["verify_rust"](report, "windows", "test")
        with self.assertRaisesRegex(ValueError, "wrong Rust target or revision"):
            GATE["verify_rust"](report, "windows", "another")
        mxc = next(row for row in results if row["id"] == "windows_launch_mxc")
        acl = next(row for row in results if row["id"] == "windows_launch_acl")
        mxc.update(backend="acl", actual=acl["actual"], expected=acl["expected"])
        with self.assertRaisesRegex(ValueError, "windows_launch_mxc"):
            GATE["verify_rust"](report, "windows", "test")
        results.remove(mxc)
        with self.assertRaisesRegex(ValueError, "windows_launch_mxc"):
            GATE["verify_rust"](report, "windows", "test")

    def test_vm_transport_rejects_stale_duplicate_missing_or_extra_records(self):
        names = {"rust-facade.json", "rust-consumers-x86_64-unknown-linux-gnu.json",
                 "cli-linux-x86_64-offline.json", "cli-linux-x86_64-network.json", "cli-linux-x86_64-build.json"}
        source = {"revision": "test", "os": "linux"}
        reports = {name: {"results": [1], "build": source, **source} for name in names}

        def encode(payload):
            return GATE["PREFIX"] + base64.b64encode(json.dumps(payload).encode()).decode() + "\n"

        with TemporaryDirectory() as tmp:
            log = Path(tmp) / "guest.log"
            dest = Path(tmp) / "reports"
            log.write_text(encode(reports), encoding="utf-8")
            GATE["extract_guest"](log, dest, "test")
            self.assertEqual({path.name for path in dest.iterdir()}, names)
            with self.assertRaisesRegex(ValueError, "wrong source"):
                GATE["extract_guest"](log, dest, "stale")
            for payload in ["", encode(reports) * 2, encode({}), encode({**reports, "../unsafe": {}})]:
                log.write_text(payload, encoding="utf-8")
                with self.assertRaises(ValueError):
                    GATE["extract_guest"](log, dest, "test")
            self.assertFalse((Path(tmp) / "unsafe").exists())

    def test_accepted_but_ignored_field_is_visible(self):
        document = {"profiles": {"app": {"filesystem": {"temp": "private"}, "ceiling": "limit"}}}
        preview = ('Source        TOML profile "app"\nTemp          Private\nNetwork       Disabled\n'
                   'Approval      Disabled\nCeiling       "limit"\nNetwork route Offline\n')
        evidence.verify_preview(preview, document, "app")
        for field, before, after in [("filesystem.temp", "Private", "Disabled"),
                                     ("missing owner limit", '"limit"', '"unused"')]:
            with self.assertRaisesRegex(ValueError, field):
                evidence.verify_preview(preview.replace(before, after), document, "app")

    def test_proxy_limits_must_match_the_effective_policy(self):
        document = {
            "profiles": {"app": {"network_limits": {"bytes": 32, "connections": 3}, "ceiling": "owner"}},
            "ceilings": {"owner": {"network_limits": {"bytes": 64, "connections": 4},
                                   "platforms": {"windows": {"network_limits": {"connections": 2}}}}},
        }
        preview = ('Source        TOML profile "app"\nTemp          Disabled\nNetwork       Disabled\n'
                   'Approval      Disabled\n  Proxy bytes 32\n  Connections 3 at once\n'
                   'Ceiling       "owner"\n  Proxy bytes 64\n  Connections 4 at once\n'
                   'Effective policy (all ceilings apply)\n  Proxy bytes 32\n  Connections 2 at once\n'
                   'Network route Offline\n')
        evidence.verify_preview(preview, document, "app", "windows")
        for before, after in [("2 at once", "3 at once"), ("32\n  Connections 2", "64\n  Connections 2"),
                              ("Effective policy (all ceilings apply)", "")]:
            with self.assertRaisesRegex(ValueError, "expected effective network_limits"):
                evidence.verify_preview(preview.replace(before, after), document, "app", "windows")


if __name__ == "__main__":
    unittest.main()
