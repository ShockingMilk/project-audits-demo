"""Finding history management."""

import json
from pathlib import Path

from audit.models import VALID_STATUSES


class HistoryError(Exception):
    pass


class FindingHistory:

    def __init__(self, path: Path):
        self.path = path

        if not path.exists():
            self.data = {"findings": {}}
        else:
            self.data = json.loads(
                path.read_text(encoding="utf-8")
            )

        if not isinstance(self.data.get("findings"), dict):
            raise HistoryError("Invalid finding history.")

    def update(self, report: dict) -> None:

        findings = self.data["findings"]
        current_ids = set()

        for finding in report["findings"]:

            finding_id = finding["finding_id"]
            current_ids.add(finding_id)

            previous = findings.get(finding_id, {})

            previous_status = previous.get("status", "open")

            if previous_status == "resolved":
                status = "open"
            else:
                status = previous_status

            findings[finding_id] = {
                "finding_id": finding_id,
                "repository": report["audit"]["repository"],
                "rule_id": finding["rule_id"],
                "severity": finding["severity"],
                "title": finding["title"],
                "subject": finding["subject"],
                "status": status,
                "first_seen": previous.get(
                    "first_seen",
                    report["audit"]["completed_at"],
                ),
                "last_seen": report["audit"]["completed_at"],
                "last_audit_id": report["audit"]["audit_id"],
                "occurrences": previous.get("occurrences", 0) + 1,
            }

        for finding_id, record in findings.items():

            if (
                record["repository"] == report["audit"]["repository"]
                and finding_id not in current_ids
            ):
                record["last_checked"] = (
                    report["audit"]["completed_at"]
                )

        self.save()

    def set_status(
        self,
        finding_id: str,
        status: str,
        reason: str = "",
    ) -> None:

        if status not in VALID_STATUSES:
            raise HistoryError(
                f"Invalid status: {status}"
            )

        record = self.data["findings"].get(finding_id)

        if record is None:
            raise HistoryError(
                f"Finding not found: {finding_id}"
            )

        record["status"] = status
        record["status_reason"] = reason

        self.save()

    def save(self) -> None:

        self.path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        temporary = self.path.with_suffix(".tmp")

        temporary.write_text(
            json.dumps(
                self.data,
                indent=2,
                sort_keys=True,
            ) + "\n",
            encoding="utf-8",
        )

        temporary.replace(self.path)

    def list_findings(self) -> list[dict]:

        return list(
            self.data["findings"].values()
        )