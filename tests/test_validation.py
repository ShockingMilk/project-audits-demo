import tempfile
import unittest
from pathlib import Path

from audit.models import AuditResult, Finding
from audit.validation import (
    ValidationError,
    load_repository_config,
    validate_report,
    validate_repository_config,
)


class ValidationTests(unittest.TestCase):

    def valid_config(self):
        return {
            "repositories": [
                {
                    "name": "sample",
                    "path": "../examples/sample",
                    "enabled": True,
                }
            ]
        }

    def valid_report(self):
        result = AuditResult(
            audit_id="A-20261202T120000Z-ABCDEF12",
            repository="sample",
            started_at="2026-12-02T12:00:00Z",
            completed_at="2026-12-02T12:00:01Z",
            findings=[
                Finding(
                    check_id="documentation",
                    rule_id="DOC-001",
                    severity="medium",
                    title="Missing documentation",
                    description="A required document is missing.",
                    subject="CONTRIBUTING.md",
                    recommendation="Add the missing document.",
                    finding_id="F-1234567890ABCDEF",
                )
            ],
            source={
                "type": "local_directory",
                "inspection": "static_read_only",
            },
        )

        return result.to_dict()

    def test_valid_configuration(self):
        validate_repository_config(self.valid_config())

    def test_missing_repositories(self):
        with self.assertRaises(ValidationError):
            validate_repository_config({})

    def test_configuration_must_be_object(self):
        with self.assertRaises(ValidationError):
            validate_repository_config([])

    def test_repository_entries_must_be_objects(self):
        with self.assertRaises(ValidationError):
            validate_repository_config({
                "repositories": ["sample"]
            })

    def test_duplicate_repository_names(self):
        config = {
            "repositories": [
                {"name": "sample", "path": "a"},
                {"name": "sample", "path": "b"},
            ]
        }

        with self.assertRaises(ValidationError):
            validate_repository_config(config)

    def test_duplicate_names_ignore_case(self):
        config = {
            "repositories": [
                {"name": "Sample", "path": "a"},
                {"name": "sample", "path": "b"},
            ]
        }

        with self.assertRaises(ValidationError):
            validate_repository_config(config)

    def test_invalid_repository_name(self):
        config = {
            "repositories": [
                {"name": "../sample", "path": "a"}
            ]
        }

        with self.assertRaises(ValidationError):
            validate_repository_config(config)

    def test_invalid_enabled_value(self):
        config = {
            "repositories": [
                {
                    "name": "sample",
                    "path": "a",
                    "enabled": "yes",
                }
            ]
        }

        with self.assertRaises(ValidationError):
            validate_repository_config(config)

    def test_integer_enabled_value_is_rejected(self):
        config = {
            "repositories": [
                {
                    "name": "sample",
                    "path": "a",
                    "enabled": 1,
                }
            ]
        }

        with self.assertRaises(ValidationError):
            validate_repository_config(config)

    def test_unknown_configuration_field(self):
        config = self.valid_config()
        config["unexpected"] = True

        with self.assertRaises(ValidationError):
            validate_repository_config(config)

    def test_invalid_utf8_configuration_raises_validation_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "repositories.json"
            path.write_bytes(b"\xff\xfe\xfa")

            with self.assertRaises(ValidationError):
                load_repository_config(path)

    def test_valid_report(self):
        validate_report(self.valid_report())

    def test_invalid_report(self):
        with self.assertRaises(ValidationError):
            validate_report({})

    def test_report_must_be_object(self):
        with self.assertRaises(ValidationError):
            validate_report([])

    def test_finding_must_be_object(self):
        report = self.valid_report()
        report["findings"] = ["not a finding"]

        with self.assertRaises(ValidationError):
            validate_report(report)

    def test_invalid_finding_identifier(self):
        report = self.valid_report()
        report["findings"][0]["finding_id"] = "../unsafe"

        with self.assertRaises(ValidationError):
            validate_report(report)

    def test_duplicate_finding_identifiers(self):
        report = self.valid_report()
        report["findings"].append(
            dict(report["findings"][0])
        )
        report["summary"]["total"] += 1
        report["summary"]["medium"] += 1

        with self.assertRaises(ValidationError):
            validate_report(report)

    def test_invalid_finding_severity(self):
        report = self.valid_report()
        report["findings"][0]["severity"] = "extreme"

        with self.assertRaises(ValidationError):
            validate_report(report)

    def test_invalid_finding_status(self):
        report = self.valid_report()
        report["findings"][0]["status"] = "unknown"

        with self.assertRaises(ValidationError):
            validate_report(report)

    def test_summary_total_must_match_findings(self):
        report = self.valid_report()
        report["summary"]["total"] = 99

        with self.assertRaises(ValidationError):
            validate_report(report)

    def test_summary_severity_count_must_match_findings(self):
        report = self.valid_report()
        report["summary"]["medium"] = 0

        with self.assertRaises(ValidationError):
            validate_report(report)

    def test_negative_summary_count_is_rejected(self):
        report = self.valid_report()
        report["summary"]["low"] = -1

        with self.assertRaises(ValidationError):
            validate_report(report)

    def test_unknown_report_field(self):
        report = self.valid_report()
        report["unexpected"] = True

        with self.assertRaises(ValidationError):
            validate_report(report)


if __name__ == "__main__":
    unittest.main()