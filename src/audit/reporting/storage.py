"""Immutable audit report storage."""

import json
from pathlib import Path

from audit.validation import validate_report
from audit.reporting.markdown import render_markdown
from audit.reporting.history import FindingHistory


def save_report(
    report: dict,
    report_root: Path,
) -> Path:

    validate_report(report)

    repository = report["audit"]["repository"]

    if not repository.replace("-", "").replace("_", "").isalnum():
        raise ValueError("Invalid repository name.")

    destination = (
        report_root
        / repository
        / "audits"
        / report["audit"]["audit_id"]
    )

    destination.mkdir(
        parents=True,
        exist_ok=False,
    )

    (destination / "report.json").write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )

    (destination / "report.md").write_text(
        render_markdown(report),
        encoding="utf-8",
    )

    history = FindingHistory(
        report_root / "history" / "findings.json"
    )

    history.update(report)

    return destination