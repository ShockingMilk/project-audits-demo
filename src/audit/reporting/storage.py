"""Immutable audit report storage."""

import json
import os
import shutil
import tempfile

from pathlib import Path

from audit.validation import validate_report
from audit.reporting.markdown import render_markdown
from audit.reporting.history import FindingHistory
from audit.reporting.sanitization import sanitize_report


class HistoryUpdateError(RuntimeError):
    """Raised when a saved snapshot cannot be added to history."""

    def __init__(self, snapshot_path: Path, cause: Exception):
        self.snapshot_path = snapshot_path
        self.cause = cause

        super().__init__(
            "The audit snapshot was saved successfully, but finding "
            f"history could not be updated: {cause}. "
            f"Snapshot location: {snapshot_path}"
        )


def _write_file(path: Path, content: str) -> None:
    """Write and flush a file before it becomes part of a snapshot."""

    with path.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


def save_report(
    report: dict,
    report_root: Path,
) -> Path:
    """Save an immutable audit snapshot and update finding history."""

    # Validate the original report before modifying any data.
    validate_report(report)

    # Redact recognized secrets consistently across every output.
    safe_report = sanitize_report(report)

    # Ensure sanitization has not produced an invalid report.
    validate_report(safe_report)

    repository = safe_report["audit"]["repository"]
    audit_id = safe_report["audit"]["audit_id"]

    report_root = Path(report_root)

    audits_root = report_root / repository / "audits"
    destination = audits_root / audit_id

    audits_root.mkdir(parents=True, exist_ok=True)

    if destination.exists():
        raise FileExistsError(
            f"Audit snapshot already exists: {destination}"
        )

    staging_path = Path(
        tempfile.mkdtemp(
            prefix=".audit-staging-",
            dir=audits_root,
        )
    )

    try:
        json_content = (
            json.dumps(
                safe_report,
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )

        markdown_content = render_markdown(safe_report)

        _write_file(
            staging_path / "report.json",
            json_content,
        )

        _write_file(
            staging_path / "report.md",
            markdown_content,
        )

        # Avoid intentionally replacing an existing snapshot.
        if destination.exists():
            raise FileExistsError(
                f"Audit snapshot already exists: {destination}"
            )

        # The staging directory is on the same filesystem as the
        # destination, allowing the directory rename to be atomic.
        staging_path.rename(destination)

    except Exception:
        if staging_path.exists():
            shutil.rmtree(staging_path, ignore_errors=True)

        raise

    # The immutable snapshot is now committed. History is a separate,
    # mutable record, so report its failure without losing the snapshot.
    try:
        history = FindingHistory(
            report_root / "history" / "findings.json"
        )

        history.update(safe_report)

    except Exception as exc:
        raise HistoryUpdateError(destination, exc) from exc

    return destination