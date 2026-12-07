"""Finding history management."""

import copy
import json
import os
import tempfile
from pathlib import Path

from audit.models import VALID_SEVERITIES, VALID_STATUSES


class HistoryError(Exception):
    """Raised when finding history is invalid or cannot be saved."""


class FindingHistory:
    """Manage persistent finding history and lifecycle state."""

    def __init__(self, path: Path):
        self.path = Path(path)

        if not self.path.exists():
            self.data = {"findings": {}}
            return

        try:
            self.data = json.loads(
                self.path.read_text(encoding="utf-8")
            )
        except (
            OSError,
            json.JSONDecodeError,
            UnicodeDecodeError,
        ) as exc:
            raise HistoryError(
                f"Unable to load finding history: {exc}"
            ) from exc

        self._validate_history()

    def _validate_history(self) -> None:
        """Validate the structure and records in the history file."""

        if not isinstance(self.data, dict):
            raise HistoryError(
                "Finding history must be an object."
            )

        findings = self.data.get("findings")

        if not isinstance(findings, dict):
            raise HistoryError(
                "Invalid finding history: 'findings' must be an object."
            )

        for finding_id, record in findings.items():
            if not isinstance(finding_id, str) or not finding_id:
                raise HistoryError(
                    "Finding history contains an invalid identifier."
                )

            if not isinstance(record, dict):
                raise HistoryError(
                    f"Invalid history record: {finding_id}"
                )

            if record.get("finding_id") != finding_id:
                raise HistoryError(
                    f"Finding identifier mismatch: {finding_id}"
                )

            for field in (
                "repository",
                "rule_id",
                "title",
                "subject",
                "first_seen",
                "last_seen",
                "last_audit_id",
            ):
                value = record.get(field)

                if not isinstance(value, str) or not value:
                    raise HistoryError(
                        f"Invalid '{field}' in history record: "
                        f"{finding_id}"
                    )

            if record.get("status") not in VALID_STATUSES:
                raise HistoryError(
                    f"Invalid status in history record: {finding_id}"
                )

            if record.get("severity") not in VALID_SEVERITIES:
                raise HistoryError(
                    f"Invalid severity in history record: {finding_id}"
                )

            occurrences = record.get("occurrences")

            if type(occurrences) is not int or occurrences < 1:
                raise HistoryError(
                    f"Invalid occurrence count: {finding_id}"
                )

            if (
                "status_reason" in record
                and not isinstance(record["status_reason"], str)
            ):
                raise HistoryError(
                    f"Invalid status reason: {finding_id}"
                )

            if (
                "last_checked" in record
                and not isinstance(record["last_checked"], str)
            ):
                raise HistoryError(
                    f"Invalid last_checked value: {finding_id}"
                )

    def update(self, report: dict) -> None:
        """Update history using the findings from a completed audit."""

        if not isinstance(report, dict):
            raise HistoryError("Audit report must be an object.")

        audit = report.get("audit")

        if not isinstance(audit, dict):
            raise HistoryError(
                "Audit report is missing valid audit metadata."
            )

        repository = audit.get("repository")
        completed_at = audit.get("completed_at")
        audit_id = audit.get("audit_id")
        report_findings = report.get("findings")

        if not isinstance(repository, str) or not repository:
            raise HistoryError("Invalid audit repository.")

        if not isinstance(completed_at, str) or not completed_at:
            raise HistoryError("Invalid audit completion timestamp.")

        if not isinstance(audit_id, str) or not audit_id:
            raise HistoryError("Invalid audit identifier.")

        if not isinstance(report_findings, list):
            raise HistoryError("Audit findings must be a list.")

        # Work on a separate copy. The active history is not changed
        # unless the updated data is successfully saved.
        original_data = self.data
        self.data = copy.deepcopy(original_data)

        try:
            findings = self.data["findings"]
            current_ids = set()

            for finding in report_findings:
                if not isinstance(finding, dict):
                    raise HistoryError(
                        "Audit findings must contain objects."
                    )

                finding_id = finding.get("finding_id")

                if not isinstance(finding_id, str) or not finding_id:
                    raise HistoryError(
                        "Audit finding is missing its identifier."
                    )

                if finding_id in current_ids:
                    raise HistoryError(
                        f"Duplicate finding identifier: {finding_id}"
                    )

                current_ids.add(finding_id)

                previous = findings.get(finding_id, {})

                previous_status = previous.get("status", "open")

                if previous_status == "resolved":
                    status = "open"
                else:
                    status = previous_status

                # Preserve existing metadata, including status_reason.
                record = dict(previous)

                record.update({
                    "finding_id": finding_id,
                    "repository": repository,
                    "rule_id": finding.get("rule_id", ""),
                    "severity": finding.get("severity", ""),
                    "title": finding.get("title", ""),
                    "subject": finding.get("subject", ""),
                    "status": status,
                    "first_seen": previous.get(
                        "first_seen",
                        completed_at,
                    ),
                    "last_seen": completed_at,
                    "last_audit_id": audit_id,
                    "occurrences": previous.get("occurrences", 0) + 1,
                })

                # A reappearing finding is no longer absent.
                record.pop("last_checked", None)

                # A resolved finding that reappears is reopened.
                # Its previous resolution reason no longer describes
                # the current status.
                if previous_status == "resolved":
                    record.pop("status_reason", None)

                findings[finding_id] = record

            # Record when existing findings were last checked and absent.
            for finding_id, record in findings.items():
                if (
                    record["repository"] == repository
                    and finding_id not in current_ids
                ):
                    record["last_checked"] = completed_at

            self.save()

        except Exception:
            # Restore the original in-memory state if anything fails.
            self.data = original_data
            raise

    def set_status(
        self,
        finding_id: str,
        status: str,
        reason: str = "",
    ) -> None:
        """Change a finding's lifecycle status."""

        if status not in VALID_STATUSES:
            raise HistoryError(
                f"Invalid status: {status}"
            )

        if not isinstance(reason, str):
            raise HistoryError(
                "Status reason must be a string."
            )

        original_data = self.data
        self.data = copy.deepcopy(original_data)

        try:
            record = self.data["findings"].get(finding_id)

            if record is None:
                raise HistoryError(
                    f"Finding not found: {finding_id}"
                )

            record["status"] = status
            record["status_reason"] = reason

            self.save()

        except Exception:
            # Restore the original in-memory state if anything fails.
            self.data = original_data
            raise

    def save(self) -> None:
        """Save history using a uniquely named temporary file."""

        temporary_path = None

        try:
            self.path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            file_descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                dir=self.path.parent,
            )

            temporary_path = Path(temporary_name)

            with os.fdopen(
                file_descriptor,
                "w",
                encoding="utf-8",
            ) as temporary_file:
                json.dump(
                    self.data,
                    temporary_file,
                    indent=2,
                    sort_keys=True,
                )

                temporary_file.write("\n")
                temporary_file.flush()
                os.fsync(temporary_file.fileno())

            temporary_path.replace(self.path)

        except OSError as exc:
            raise HistoryError(
                f"Unable to save finding history: {exc}"
            ) from exc

        finally:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def list_findings(self) -> list[dict]:
        """Return all finding history records."""
        return list(self.data["findings"].values())
