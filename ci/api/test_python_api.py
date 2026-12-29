#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regressions for both halves of Python's public package."""

import json
import unittest

import python_api

STUB = """
__all__ = ["Command"]

class Command:
    @property
    def name(self) -> str: ...

    def timeout_ms(self, limit: int) -> Command: ...
"""
FACADE = """
from ._cageforge import Command
__all__ = ["Command", "Mode", "Host"]

class Mode(str, Enum):
    LIMIT = "limit"

class Host:
    @overload
    def decide(self, command: Command) -> bool: ...
    def decide(self, command):
        return False
"""
EXPECTED = {
    "command.timeout": {
        "Command": "class Command()",
        "Command.name": "@property def name(self) -> str",
        "Command.timeout_ms": "def timeout_ms(self, limit: int) -> Command",
        "Mode": "class Mode(str, Enum)",
        "Mode.LIMIT": "LIMIT = 'limit'",
    },
    "grant.approve": {
        "Host": "class Host()",
        "Host.decide": "@overload def decide(self, command: Command) -> bool | def decide(self, command)",
    },
}


class PythonInventoryTests(unittest.TestCase):
    def test_public_signature_and_overloads(self):
        observed = python_api.discover(STUB, FACADE)
        actual = python_api.classify(observed, EXPECTED)
        self.assertEqual(actual, {k: sorted(v) for k, v in EXPECTED.items()})
        self.assertEqual(
            python_api.check()["command.env"],
            [
                "Command.env",
                "Command.env_remove",
                "EnvironmentBase",
                "EnvironmentBase.ALL",
                "EnvironmentBase.CORE",
                "EnvironmentBase.NONE",
                "EnvironmentFilterAction",
                "EnvironmentFilterAction.EXCLUDE",
                "EnvironmentFilterAction.INCLUDE",
                "LaunchRequest.environment_base",
                "LaunchRequest.environment_filters",
                "LaunchRequest.environment_overrides",
                "SandboxBuilder.env",
            ],
        )

    def test_missing_import_with_unchanged_stub(self):
        source = FACADE.replace("from ._cageforge import Command", "")
        with self.assertRaisesRegex(ValueError, "extension imports.*Command"):
            python_api.discover(STUB, source)

    def test_hidden_or_missing_export(self):
        with self.assertRaisesRegex(ValueError, "package exports.*Host"):
            python_api.discover(STUB, FACADE.replace(', "Host"', ""))

    def test_new_public_entries_on_either_side(self):
        for stub, facade, field in (
            (STUB + "    def timeout(self): ...", FACADE, "Command.timeout"),
            (STUB, FACADE + "    def review(self): ...", "Host.review"),
            (
                STUB,
                FACADE.replace("class Host", '    OFF = "off"\nclass Host'),
                "Mode.OFF",
            ),
        ):
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ValueError, f"unclassified.*{field}"),
            ):
                python_api.classify(python_api.discover(stub, facade), EXPECTED)

    def test_removed_property_and_changed_signatures(self):
        for stub, facade, error in (
            (
                STUB.replace("    @property\n    def name(self) -> str: ...", ""),
                FACADE,
                "removed Command.name",
            ),
            (STUB.replace("@property", "@staticmethod"), FACADE, "Command.name"),
            (STUB.replace("limit: int", "seconds: int"), FACADE, "Command.timeout_ms"),
            (STUB, FACADE.replace("limit", "other"), "Mode.LIMIT"),
            (STUB, FACADE.replace("-> bool", "-> int"), "Host.decide"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                python_api.classify(python_api.discover(stub, facade), EXPECTED)

    def test_conflicting_assignments(self):
        observed = python_api.discover(STUB, FACADE)
        with self.assertRaisesRegex(ValueError, "Mode.LIMIT belongs to both"):
            python_api.classify(
                observed, {**EXPECTED, "other": {"Mode.LIMIT": observed["Mode.LIMIT"]}}
            )
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            json.loads('{"Command":1,"Command":2}', object_pairs_hook=python_api.unique)


if __name__ == "__main__":
    unittest.main()
