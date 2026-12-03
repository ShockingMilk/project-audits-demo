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

    def test_excluded_directories_are_not_scanned(self):

        with tempfile.TemporaryDirectory() as directory:

            root = Path(directory)
            excluded = root / ".git"
            excluded.mkdir()

            (excluded / "secret.txt").write_text(
                "ghp_DEMONSTRATIONONLY12345678901234567890",
                encoding="utf-8",
            )

            result = inspect_repository("sample", root)

            security_findings = [
                finding
                for finding in result.findings
                if finding.check_id == "security"
            ]

            self.assertEqual(security_findings, [])

    def test_external_symlink_is_not_scanned(self):

        with tempfile.TemporaryDirectory() as directory:

            root = Path(directory) / "repository"
            outside = Path(directory) / "outside"

            root.mkdir()
            outside.mkdir()

            secret_file = outside / "secret.txt"
            secret_file.write_text(
                "ghp_DEMONSTRATIONONLY12345678901234567890",
                encoding="utf-8",
            )

            link = root / "external-link.txt"

            try:
                link.symlink_to(secret_file)
            except (OSError, NotImplementedError):
                self.skipTest("Symbolic links are unavailable.")

            result = inspect_repository("sample", root)

            security_findings = [
                finding
                for finding in result.findings
                if finding.check_id == "security"
            ]

            self.assertEqual(security_findings, [])

    def test_binary_files_are_not_scanned(self):

        with tempfile.TemporaryDirectory() as directory:

            root = Path(directory)

            (root / "binary.dat").write_bytes(
                b"\x00ghp_DEMONSTRATIONONLY12345678901234567890"
            )

            result = inspect_repository("sample", root)

            security_findings = [
                finding
                for finding in result.findings
                if finding.check_id == "security"
            ]

            self.assertEqual(security_findings, [])

    def test_oversized_files_are_not_scanned(self):

        with tempfile.TemporaryDirectory() as directory:

            root = Path(directory)

            large_file = root / "large.txt"

            large_file.write_text(
                "ghp_DEMONSTRATIONONLY12345678901234567890"
                + ("A" * 1_000_000),
                encoding="utf-8",
            )

            result = inspect_repository("sample", root)

            security_findings = [
                finding
                for finding in result.findings
                if finding.check_id == "security"
            ]

            self.assertEqual(security_findings, [])

    def test_fine_grained_github_token_is_detected(self):

        with tempfile.TemporaryDirectory() as directory:

            root = Path(directory)

            (root / "config.txt").write_text(
                "TOKEN=github_pat_DEMONSTRATIONONLY12345678901234567890",
                encoding="utf-8",
            )

            result = inspect_repository("sample", root)

            rule_ids = {
                finding.rule_id
                for finding in result.findings
            }

            self.assertIn("SEC-004", rule_ids)

    def test_unreadable_utf8_content_is_skipped(self):

        with tempfile.TemporaryDirectory() as directory:

            root = Path(directory)

            (root / "invalid.txt").write_bytes(
                b"\xff\xfe\xfa\x00"
            )

            result = inspect_repository("sample", root)

            security_findings = [
                finding
                for finding in result.findings
                if finding.check_id == "security"
            ]

            self.assertEqual(security_findings, [])


if __name__ == "__main__":
    unittest.main()