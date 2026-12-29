# SPDX-License-Identifier: Apache-2.0
"""Reject incomplete reviews even when the signature snapshots were regenerated."""

import unittest

import contract
import rust_api


class Coverage(unittest.TestCase):
    def setUp(self):
        self.operations = contract.read(contract.HERE / "operations.json")
        self.rust = rust_api.exports()
        self.inventory = contract.read(rust_api.CONTRACT)
        self.python = contract.python_api.check()
        self.jvm = contract.jvm_api.check()
        self.cases = contract.scenarios()
        self.documents = contract.documents()

    def verify(self):
        contract.verify(
            self.operations, self.rust, self.python, self.jvm,
            self.cases, self.documents, self.inventory,
        )

    def test_new_method_and_enum_need_classification(self):
        for member in ("Command.unreviewed", "NetworkRoute.NewRoute"):
            with self.subTest(member=member), self.assertRaisesRegex(ValueError, member):
                owner, name = member.split(".")
                self.inventory["since_0_17"]["cageforge::" + owner] = {"linux": "+" + name}
                self.verify()
            self.inventory = contract.read(rust_api.CONTRACT)

    def test_removal_since_baseline_requires_a_replacement(self):
        self.inventory["since_0_17"]["cageforge::Session"] = {"linux": "-retired"}
        with self.assertRaisesRegex(ValueError, "Session.retired: unmapped Rust removal"):
            self.verify()

    def test_removed_rust_method(self):
        self.rust.remove("cageforge::Session.apply")
        with self.assertRaisesRegex(ValueError, "session.apply.*Session.apply"):
            self.verify()

    def test_missing_binding(self):
        for mapping, language in ((self.python, "Python"), (self.jvm, "Java/Kotlin")):
            original = mapping.pop("command.timeout")
            with self.assertRaisesRegex(ValueError, f"{language}.*command.timeout"):
                self.verify()
            mapping["command.timeout"] = original

    def test_missing_toml(self):
        self.documents.remove("network-gateway.toml")
        with self.assertRaisesRegex(ValueError, "config.validate.*network-gateway"):
            self.verify()

    def test_unregistered_example(self):
        self.cases.remove("permission_session")
        with self.assertRaisesRegex(ValueError, "session.apply.*permission_session"):
            self.verify()

    def test_changed_enum_variant_or_signature(self):
        for old, new in (("Read", "Other"), ("milliseconds", "seconds")):
            with self.subTest(old=old), self.assertRaisesRegex(ValueError, "Command Rust windows"):
                rust_api.compare({"Command": {"sig": rust_api.digest(old)}},
                                 {"Command": {"sig": rust_api.digest(new)}}, "windows")


if __name__ == "__main__":
    unittest.main()
