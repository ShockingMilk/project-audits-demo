import argparse
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from audit.cli import (
    RepositoryPathError,
    build_parser,
    command_audit,
    command_authorize,
    command_history,
    command_status,
    resolve_repository_path,
)
from audit.reporting.history import HistoryError
from audit.reporting.storage import HistoryUpdateError


class CLITests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

        self.project = self.root / "project"
        self.project.mkdir()

        self.config_directory = self.project / "config"
        self.config_directory.mkdir()

        self.repository = self.project / "example-project"
        self.repository.mkdir()

        self.config_path = (
            self.config_directory / "repositories.json"
        )

        self.config = {
            "repositories": [
                {
                    "name": "example-project",
                    "path": "../example-project",
                    "enabled": True,
                }
            ]
        }

        self.write_config()

    def tearDown(self):
        self.temp.cleanup()

    def write_config(self, config=None):
        self.config_path.write_text(
            json.dumps(config or self.config),
            encoding="utf-8",
        )

    def make_args(self, **kwargs):
        defaults = {
            "config": str(self.config_path),
            "repository": None,
        }
        defaults.update(kwargs)
        return argparse.Namespace(**defaults)

    def capture_output(self, function, *args):
        output = io.StringIO()

        with redirect_stdout(output):
            result = function(*args)

        return result, output.getvalue()

    def make_result(self, findings=2):
        report = {
            "summary": {
                "total": findings,
            }
        }

        result = Mock()
        result.to_dict.return_value = report

        return result

    def test_parser_accepts_all_commands(self):

        parser = build_parser()

        commands = [
            ["audit"],
            ["history"],
            ["status"],
            [
                "authorize",
                "F-0123456789ABCDEF",
                "--reason",
                "Reviewed.",
            ],
        ]

        for command in commands:
            with self.subTest(command=command):
                args = parser.parse_args(command)
                self.assertEqual(args.command, command[0])

    def test_parser_requires_authorization_reason(self):

        parser = build_parser()

        with self.assertRaises(SystemExit):
            parser.parse_args([
                "authorize",
                "F-0123456789ABCDEF",
            ])

    def test_resolve_repository_path_accepts_valid_path(self):

        target = resolve_repository_path(
            "../example-project",
            self.config_directory,
            self.project,
        )

        self.assertEqual(
            target.resolve(),
            self.repository.resolve(),
        )

    def test_resolve_repository_path_rejects_outside_path(self):

        outside = self.root / "outside"
        outside.mkdir()

        with self.assertRaises(RepositoryPathError):
            resolve_repository_path(
                str(outside),
                self.config_directory,
                self.project,
            )

    def test_resolve_repository_path_rejects_missing_path(self):

        with self.assertRaises(RepositoryPathError):
            resolve_repository_path(
                "../missing-project",
                self.config_directory,
                self.project,
            )

    @patch("audit.cli.save_report")
    @patch("audit.cli.inspect_repository")
    def test_audit_runs_enabled_repository(
        self,
        inspect,
        save,
    ):

        inspect.return_value = self.make_result()
        save.return_value = self.root / "report"

        with patch(
            "audit.cli.PROJECT_ROOT",
            self.project,
        ):
            result, output = self.capture_output(
                command_audit,
                self.make_args(),
            )

        self.assertEqual(result, 0)
        inspect.assert_called_once()
        save.assert_called_once()
        self.assertIn("[OK] example-project: 2 findings", output)

    @patch("audit.cli.inspect_repository")
    def test_audit_selects_repository_case_insensitively(
        self,
        inspect,
    ):

        with patch(
            "audit.cli.PROJECT_ROOT",
            self.project,
        ), patch(
            "audit.cli.save_report",
            return_value=self.root / "report",
        ):
            inspect.return_value = self.make_result()

            result, output = self.capture_output(
                command_audit,
                self.make_args(repository="EXAMPLE-PROJECT"),
            )

        self.assertEqual(result, 0)
        inspect.assert_called_once()
        self.assertIn("[OK] example-project", output)

    def test_audit_rejects_unknown_repository(self):

        with patch(
            "audit.cli.PROJECT_ROOT",
            self.project,
        ):
            result, output = self.capture_output(
                command_audit,
                self.make_args(repository="missing"),
            )

        self.assertEqual(result, 1)
        self.assertIn("No enabled repository matched", output)

    def test_audit_handles_invalid_configuration(self):

        self.config_path.write_text(
            "{ invalid json",
            encoding="utf-8",
        )

        result, output = self.capture_output(
            command_audit,
            self.make_args(),
        )

        self.assertEqual(result, 1)
        self.assertIn("Configuration error:", output)

    @patch("audit.cli.inspect_repository")
    @patch("audit.cli.save_report")
    def test_audit_continues_after_repository_failure(
        self,
        save,
        inspect,
    ):

        second_repository = self.project / "second-project"
        second_repository.mkdir()

        config = {
            "repositories": [
                {
                    "name": "example-project",
                    "path": "../example-project",
                    "enabled": True,
                },
                {
                    "name": "second-project",
                    "path": "../second-project",
                    "enabled": True,
                },
            ]
        }

        self.write_config(config)

        inspect.side_effect = [
            RuntimeError("Simulated inspection failure."),
            self.make_result(1),
        ]

        save.return_value = self.root / "report"

        with patch(
            "audit.cli.PROJECT_ROOT",
            self.project,
        ):
            result, output = self.capture_output(
                command_audit,
                self.make_args(),
            )

        self.assertEqual(result, 1)
        self.assertEqual(inspect.call_count, 2)
        self.assertIn("[ERROR] example-project", output)
        self.assertIn("[OK] second-project", output)

    @patch("audit.cli.inspect_repository")
    @patch("audit.cli.save_report")
    def test_audit_reports_snapshot_saved_when_history_fails(
        self,
        save,
        inspect,
    ):

        inspect.return_value = self.make_result()

        snapshot = self.root / "saved-snapshot"

        save.side_effect = HistoryUpdateError(
            snapshot,
            RuntimeError("Simulated history failure."),
        )

        with patch(
            "audit.cli.PROJECT_ROOT",
            self.project,
        ):
            result, output = self.capture_output(
                command_audit,
                self.make_args(),
            )

        self.assertEqual(result, 1)
        self.assertIn("snapshot was saved", output)
        self.assertIn(str(snapshot), output)

    @patch("audit.cli.get_history")
    def test_history_displays_findings(self, get_history):

        get_history.return_value.list_findings.return_value = [
            {
                "finding_id": "F-0123456789ABCDEF",
                "status": "open",
                "severity": "high",
                "repository": "example-project",
                "title": "Example finding",
            }
        ]

        result, output = self.capture_output(
            command_history,
            argparse.Namespace(),
        )

        self.assertEqual(result, 0)
        self.assertIn("Example finding", output)
        self.assertIn("high", output)


    @patch("audit.cli.get_history")
    def test_history_escapes_terminal_control_characters(self, get_history):

        get_history.return_value.list_findings.return_value = [
            {
                "finding_id": "F-0123456789ABCDEF",
                "status": "open",
                "severity": "high",
                "repository": "example-project",
                "title": "Example\x1b[31m\nInjected\u202eTitle",
            }
        ]

        result, output = self.capture_output(
            command_history,
            argparse.Namespace(),
        )

        self.assertEqual(result, 0)

        # The embedded ANSI escape, newline, and bidi control must
        # appear as visible escape sequences rather than active controls.
        self.assertIn(
            r"\x1b[31m\x0aInjected\u202eTitle",
            output,
        )

        # The finding must remain on a single physical output line.
        self.assertEqual(output.count("\n"), 1)

    @patch("audit.cli.get_history")
    def test_history_handles_empty_history(self, get_history):

        get_history.return_value.list_findings.return_value = []

        result, output = self.capture_output(
            command_history,
            argparse.Namespace(),
        )

        self.assertEqual(result, 0)
        self.assertIn("No finding history available", output)

    @patch("audit.cli.get_history")
    def test_history_handles_malformed_history(self, get_history):

        get_history.side_effect = HistoryError("Invalid history.")

        result, output = self.capture_output(
            command_history,
            argparse.Namespace(),
        )

        self.assertEqual(result, 1)
        self.assertIn("Unable to read finding history", output)

    @patch("audit.cli.get_history")
    def test_status_displays_lifecycle_counts(self, get_history):

        get_history.return_value.list_findings.return_value = [
            {"status": "open"},
            {"status": "open"},
            {"status": "accepted"},
            {"status": "resolved"},
        ]

        result, output = self.capture_output(
            command_status,
            argparse.Namespace(),
        )

        self.assertEqual(result, 0)
        self.assertIn("Tracked findings: 4", output)
        self.assertIn("open: 2", output)
        self.assertIn("accepted: 1", output)
        self.assertIn("resolved: 1", output)

    @patch("audit.cli.get_history")
    def test_status_handles_history_error(self, get_history):

        get_history.side_effect = HistoryError("Invalid history.")

        result, output = self.capture_output(
            command_status,
            argparse.Namespace(),
        )

        self.assertEqual(result, 1)
        self.assertIn("Unable to read finding history", output)

    @patch("audit.cli.get_history")
    def test_authorize_accepts_finding_with_reason(self, get_history):

        history = Mock()
        get_history.return_value = history

        args = argparse.Namespace(
            finding_id="F-0123456789ABCDEF",
            reason="Reviewed and accepted.",
        )

        result, output = self.capture_output(
            command_authorize,
            args,
        )

        self.assertEqual(result, 0)

        history.set_status.assert_called_once_with(
            "F-0123456789ABCDEF",
            "accepted",
            "Reviewed and accepted.",
        )

        self.assertIn("marked as accepted", output)

    @patch("audit.cli.get_history")
    def test_authorize_rejects_blank_reason(self, get_history):

        args = argparse.Namespace(
            finding_id="F-0123456789ABCDEF",
            reason="   ",
        )

        result, output = self.capture_output(
            command_authorize,
            args,
        )

        self.assertEqual(result, 1)
        get_history.assert_not_called()
        self.assertIn("non-empty reason is required", output)

    @patch("audit.cli.get_history")
    def test_authorize_handles_missing_finding(self, get_history):

        history = Mock()
        history.set_status.side_effect = HistoryError(
            "Finding not found."
        )
        get_history.return_value = history

        args = argparse.Namespace(
            finding_id="F-0123456789ABCDEF",
            reason="Reviewed.",
        )

        result, output = self.capture_output(
            command_authorize,
            args,
        )

        self.assertEqual(result, 1)
        self.assertIn("Unable to update finding", output)


if __name__ == "__main__":
    unittest.main()