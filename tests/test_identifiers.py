import unittest

from audit.identifiers import generate_finding_id


class IdentifierTests(unittest.TestCase):

    def test_identifier_is_deterministic(self):

        first = generate_finding_id(
            "security",
            "config/settings.json",
            "SEC-001",
        )

        second = generate_finding_id(
            "security",
            "config/settings.json",
            "SEC-001",
        )

        self.assertEqual(first, second)

    def test_identifier_changes_with_subject(self):

        first = generate_finding_id(
            "security",
            "config/a.json",
            "SEC-001",
        )

        second = generate_finding_id(
            "security",
            "config/b.json",
            "SEC-001",
        )

        self.assertNotEqual(first, second)

    def test_identifier_format(self):

        identifier = generate_finding_id(
            "documentation",
            "README.md",
        )

        self.assertRegex(identifier, r"^F-[A-F0-9]{16}$")


if __name__ == "__main__":
    unittest.main()