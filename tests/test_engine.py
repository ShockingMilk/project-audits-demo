import tempfile
import unittest

from pathlib import Path

from audit.engine import inspect_repository


class EngineTests(unittest.TestCase):

    def test_healthy_repository(self):

        root = (
            Path(__file__).parent.parent
            / "examples"
            / "healthy-project"
        )

        result = inspect_repository(
            "healthy-project",
            root,
        )

        self.assertEqual(len(result.findings), 0)

    def test_incomplete_repository(self):

        root = (
            Path(__file__).parent.parent
            / "examples"
            / "incomplete-project"
        )

        result = inspect_repository(
            "incomplete-project",
            root,
        )

        rule_ids = {
            finding.rule_id
            for finding in result.findings
        }

        self.assertIn("DOC-001", rule_ids)
        self.assertIn("CI-001", rule_ids)

    def test_security_indicator(self):

        root = (
            Path(__file__).parent.parent
            / "examples"
            / "restricted-project"
        )

        result = inspect_repository(
            "restricted-project",
            root,
        )

        security_findings = [
            finding
            for finding in result.findings
            if finding.check_id == "security"
        ]

        self.assertGreaterEqual(
            len(security_findings),
            1,
        )

        self.assertEqual(
            security_findings[0].severity,
            "critical",
        )

        self.assertNotIn(
            "ghp_DEMONSTRATION",
            security_findings[0].description,
        )

    def test_missing_repository(self):

        with tempfile.TemporaryDirectory() as directory:

            missing = Path(directory) / "missing"

            with self.assertRaises(FileNotFoundError):
                inspect_repository("missing", missing)


if __name__ == "__main__":
    unittest.main()