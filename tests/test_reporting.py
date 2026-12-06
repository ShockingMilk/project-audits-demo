import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from audit.engine import inspect_repository
from audit.reporting import storage
from audit.reporting.history import FindingHistory, HistoryError
from audit.reporting.markdown import render_markdown
from audit.reporting.sanitization import markdown_code
from audit.reporting.storage import (
    HistoryUpdateError,
    save_report,
)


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

    def test_status_reason_survives_subsequent_audit(self):

        history_path = self.root / "history" / "findings.json"

        history = FindingHistory(history_path)
        history.update(self.report)

        finding_id = history.list_findings()[0]["finding_id"]

        reason = "Reviewed and explicitly accepted."

        history.set_status(
            finding_id,
            "accepted",
            reason,
        )

        history.update(self.report)

        updated = FindingHistory(history_path)

        record = next(
            item
            for item in updated.list_findings()
            if item["finding_id"] == finding_id
        )

        self.assertEqual(record["status"], "accepted")
        self.assertEqual(record["status_reason"], reason)

    def test_reappearing_finding_clears_last_checked(self):

        history_path = self.root / "history" / "findings.json"

        history = FindingHistory(history_path)
        history.update(self.report)

        finding_id = history.list_findings()[0]["finding_id"]

        absent_report = dict(self.report)
        absent_report["findings"] = []
        absent_report["summary"] = {
            "total": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
        }

        history.update(absent_report)

        absent_history = FindingHistory(history_path)

        absent_record = next(
            item
            for item in absent_history.list_findings()
            if item["finding_id"] == finding_id
        )

        self.assertIn("last_checked", absent_record)

        absent_history.update(self.report)

        updated = FindingHistory(history_path)

        record = next(
            item
            for item in updated.list_findings()
            if item["finding_id"] == finding_id
        )

        self.assertNotIn("last_checked", record)

    def test_malformed_history_json_raises_history_error(self):

        history_path = self.root / "history" / "findings.json"
        history_path.parent.mkdir(parents=True)

        history_path.write_text(
            '{"findings": ',
            encoding="utf-8",
        )

        with self.assertRaises(HistoryError):
            FindingHistory(history_path)

    def test_invalid_history_structure_raises_history_error(self):

        history_path = self.root / "history" / "findings.json"
        history_path.parent.mkdir(parents=True)

        history_path.write_text(
            json.dumps({
                "findings": []
            }),
            encoding="utf-8",
        )

        with self.assertRaises(HistoryError):
            FindingHistory(history_path)

    def test_invalid_utf8_history_raises_history_error(self):

        history_path = self.root / "history" / "findings.json"
        history_path.parent.mkdir(parents=True)

        history_path.write_bytes(b"\xff\xfe\xfa")

        with self.assertRaises(HistoryError):
            FindingHistory(history_path)

    def test_invalid_status_does_not_modify_record(self):

        history_path = self.root / "history" / "findings.json"

        history = FindingHistory(history_path)
        history.update(self.report)

        finding_id = history.list_findings()[0]["finding_id"]

        history.set_status(
            finding_id,
            "accepted",
            "Previously approved.",
        )

        before = next(
            item.copy()
            for item in history.list_findings()
            if item["finding_id"] == finding_id
        )

        with self.assertRaises(HistoryError):
            history.set_status(
                finding_id,
                "invalid_status",
                "This should not be saved.",
            )

        updated = FindingHistory(history_path)

        after = next(
            item
            for item in updated.list_findings()
            if item["finding_id"] == finding_id
        )

        self.assertEqual(after, before)

    def test_credentials_are_redacted_in_both_report_formats(self):

        token = "github_pat_DEMONSTRATIONONLY12345678901234567890"

        report = json.loads(json.dumps(self.report))
        report["findings"][0]["description"] = (
            f"Potential credential: {token}"
        )

        destination = save_report(report, self.root)

        json_content = (
            destination / "report.json"
        ).read_text(encoding="utf-8")

        markdown_content = (
            destination / "report.md"
        ).read_text(encoding="utf-8")

        self.assertNotIn(token, json_content)
        self.assertNotIn(token, markdown_content)

        self.assertIn("[REDACTED]", json_content)
        self.assertIn("[REDACTED]", markdown_content)

    def test_markdown_title_cannot_inject_heading(self):

        report = json.loads(json.dumps(self.report))
        report["findings"][0]["title"] = (
            "Normal title\n# Injected heading"
        )

        markdown = render_markdown(report)

        self.assertNotIn(
            "\n# Injected heading",
            markdown,
        )

        self.assertIn(
            r"Normal title \# Injected heading",
            markdown,
        )

    def test_markdown_code_handles_embedded_backticks(self):

        rendered = markdown_code("value`with``backticks")

        self.assertEqual(
            rendered,
            "```value`with``backticks```",
        )

    def test_failed_snapshot_write_leaves_no_partial_snapshot(self):

        original_write = storage._write_file
        call_count = 0

        def fail_second_write(path, content):
            nonlocal call_count
            call_count += 1

            if call_count == 2:
                raise OSError("Simulated write failure.")

            original_write(path, content)

        with patch(
            "audit.reporting.storage._write_file",
            side_effect=fail_second_write,
        ), self.assertRaises(OSError):
            save_report(self.report, self.root)

        audits_root = (
            self.root
            / "incomplete-project"
            / "audits"
        )

        self.assertFalse(
            (
                audits_root
                / self.report["audit"]["audit_id"]
            ).exists()
        )

        self.assertEqual(
            list(audits_root.iterdir()),
            [],
        )

    def test_history_failure_preserves_saved_snapshot(self):

        with patch(
            "audit.reporting.storage.FindingHistory.update",
            side_effect=RuntimeError("Simulated history failure."),
        ), self.assertRaises(HistoryUpdateError) as context:
            save_report(self.report, self.root)

        snapshot_path = context.exception.snapshot_path

        self.assertTrue(snapshot_path.is_dir())
        self.assertTrue(
            (snapshot_path / "report.json").is_file()
        )
        self.assertTrue(
            (snapshot_path / "report.md").is_file()
        )

        self.assertIn(
            str(snapshot_path),
            str(context.exception),
        )


if __name__ == "__main__":
    unittest.main()