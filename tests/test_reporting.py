import tempfile
import unittest

from pathlib import Path

from audit.engine import inspect_repository
from audit.reporting.history import FindingHistory
from audit.reporting.storage import save_report


class ReportingTests(unittest.TestCase):

    def setUp(self):

        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        self.example = (
            Path(__file__).parent.parent
            / "examples"
            / "incomplete-project"
        )

        self.result = inspect_repository(
            "incomplete-project",
            self.example,
        )

        self.report = self.result.to_dict()

    def tearDown(self):
        self.temp.cleanup()

    def test_report_storage(self):

        destination = save_report(
            self.report,
            self.root,
        )

        self.assertTrue(
            (destination / "report.json").is_file()
        )

        self.assertTrue(
            (destination / "report.md").is_file()
        )

    def test_snapshot_cannot_be_overwritten(self):

        save_report(self.report, self.root)

        with self.assertRaises(FileExistsError):
            save_report(self.report, self.root)

    def test_history_creation(self):

        history_path = self.root / "history" / "findings.json"

        history = FindingHistory(history_path)
        history.update(self.report)

        self.assertTrue(history_path.is_file())

        self.assertGreater(
            len(history.list_findings()),
            0,
        )

    def test_finding_status_update(self):

        history_path = self.root / "history" / "findings.json"

        history = FindingHistory(history_path)
        history.update(self.report)

        finding_id = history.list_findings()[0]["finding_id"]

        history.set_status(
            finding_id,
            "resolved",
            "Verified in demonstration.",
        )

        updated = FindingHistory(history_path)

        record = next(
            item
            for item in updated.list_findings()
            if item["finding_id"] == finding_id
        )

        self.assertEqual(record["status"], "resolved")

    def test_resolved_finding_reopens(self):

        history_path = self.root / "history" / "findings.json"

        history = FindingHistory(history_path)
        history.update(self.report)

        finding_id = history.list_findings()[0]["finding_id"]

        history.set_status(
            finding_id,
            "resolved",
            "Fixed.",
        )

        history.update(self.report)

        updated = FindingHistory(history_path)

        record = next(
            item
            for item in updated.list_findings()
            if item["finding_id"] == finding_id
        )

        self.assertEqual(record["status"], "open")


if __name__ == "__main__":
    unittest.main()