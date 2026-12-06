"""Configuration and report validation."""

import json
import re
from pathlib import Path

from audit.models import VALID_SEVERITIES, VALID_STATUSES


class ValidationError(Exception):
    """Raised when audit data is invalid."""


REPOSITORY_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_-]+$")
AUDIT_ID_PATTERN = re.compile(
    r"^A-\d{8}T\d{6}Z-[A-F0-9]{8}$"
)
FINDING_ID_PATTERN = re.compile(r"^F-[A-F0-9]{16}$")

CONFIG_FIELDS = {"repositories"}
REPOSITORY_FIELDS = {"name", "path", "enabled"}

REPORT_FIELDS = {
    "schema_version",
    "audit",
    "source",
    "summary",
    "findings",
    "notes",
}

AUDIT_FIELDS = {
    "audit_id",
    "repository",
    "started_at",
    "completed_at",
}


def _require_object(value, description):
    if not isinstance(value, dict):
        raise ValidationError(
            f"{description} must be an object."
        )


def _require_nonempty_string(value, description):
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(
            f"{description} must be a non-empty string."
        )


def _reject_unknown_fields(value, allowed, description):
    unknown = set(value) - allowed

    if unknown:
        raise ValidationError(
            f"Unknown {description} fields: {sorted(unknown)}"
        )


def validate_repository_config(config: dict) -> None:
    """Validate repository configuration structure and values."""

    _require_object(config, "Configuration")
    _reject_unknown_fields(
        config,
        CONFIG_FIELDS,
        "configuration",
    )

    repositories = config.get("repositories")

    if not isinstance(repositories, list):
        raise ValidationError(
            "'repositories' must be a list."
        )

    names = set()

    for index, repository in enumerate(repositories):
        description = f"Repository entry {index + 1}"

        _require_object(repository, description)
        _reject_unknown_fields(
            repository,
            REPOSITORY_FIELDS,
            "repository",
        )

        name = repository.get("name")
        path = repository.get("path")
        enabled = repository.get("enabled", True)

        _require_nonempty_string(
            name,
            f"{description} name",
        )

        if name != name.strip():
            raise ValidationError(
                f"{description} name cannot contain "
                "leading or trailing whitespace."
            )

        if not REPOSITORY_NAME_PATTERN.fullmatch(name):
            raise ValidationError(
                f"Invalid repository name: {name}"
            )

        normalized_name = name.casefold()

        if normalized_name in names:
            raise ValidationError(
                f"Duplicate repository name: {name}"
            )

        names.add(normalized_name)

        _require_nonempty_string(
            path,
            f"Repository '{name}' path",
        )

        if type(enabled) is not bool:
            raise ValidationError(
                f"Invalid enabled value for '{name}'."
            )


def validate_report(report: dict) -> None:
    """Validate the structure and internal consistency of an audit report."""

    _require_object(report, "Report")
    _reject_unknown_fields(
        report,
        REPORT_FIELDS,
        "report",
    )

    required = {
        "schema_version",
        "audit",
        "source",
        "summary",
        "findings",
    }

    missing = required - report.keys()

    if missing:
        raise ValidationError(
            f"Missing report fields: {sorted(missing)}"
        )

    if report["schema_version"] != "1.0":
        raise ValidationError(
            "Unsupported report schema version."
        )

    audit = report["audit"]
    _require_object(audit, "Report audit metadata")

    missing_audit_fields = AUDIT_FIELDS - audit.keys()

    if missing_audit_fields:
        raise ValidationError(
            "Missing audit fields: "
            f"{sorted(missing_audit_fields)}"
        )

    _reject_unknown_fields(
        audit,
        AUDIT_FIELDS,
        "audit",
    )

    audit_id = audit["audit_id"]

    if (
        not isinstance(audit_id, str)
        or not AUDIT_ID_PATTERN.fullmatch(audit_id)
    ):
        raise ValidationError(
            "Invalid audit identifier."
        )

    repository = audit["repository"]

    if (
        not isinstance(repository, str)
        or not REPOSITORY_NAME_PATTERN.fullmatch(repository)
    ):
        raise ValidationError(
            "Invalid audit repository name."
        )

    _require_nonempty_string(
        audit["started_at"],
        "Audit start timestamp",
    )
    _require_nonempty_string(
        audit["completed_at"],
        "Audit completion timestamp",
    )

    _require_object(report["source"], "Report source")

    summary = report["summary"]
    _require_object(summary, "Report summary")

    required_summary_fields = {"total"} | VALID_SEVERITIES
    missing_summary_fields = required_summary_fields - summary.keys()

    if missing_summary_fields:
        raise ValidationError(
            "Missing summary fields: "
            f"{sorted(missing_summary_fields)}"
        )

    for field, count in summary.items():
        if type(count) is not int or count < 0:
            raise ValidationError(
                f"Summary field '{field}' must be a "
                "non-negative integer."
            )

    findings = report["findings"]

    if not isinstance(findings, list):
        raise ValidationError(
            "'findings' must be a list."
        )

    seen_ids = set()
    severity_counts = {
        severity: 0
        for severity in VALID_SEVERITIES
    }

    for index, finding in enumerate(findings):
        description = f"Finding {index + 1}"

        _require_object(finding, description)

        required_finding_fields = {
            "finding_id",
            "check_id",
            "rule_id",
            "severity",
            "title",
            "description",
            "subject",
            "recommendation",
            "status",
        }

        missing_finding_fields = (
            required_finding_fields - finding.keys()
        )

        if missing_finding_fields:
            raise ValidationError(
                f"{description} is missing fields: "
                f"{sorted(missing_finding_fields)}"
            )

        finding_id = finding["finding_id"]

        if (
            not isinstance(finding_id, str)
            or not FINDING_ID_PATTERN.fullmatch(finding_id)
        ):
            raise ValidationError(
                f"{description} has an invalid identifier."
            )

        if finding_id in seen_ids:
            raise ValidationError(
                f"Duplicate finding identifier: {finding_id}"
            )

        seen_ids.add(finding_id)

        severity = finding["severity"]

        if severity not in VALID_SEVERITIES:
            raise ValidationError(
                f"{description} has an invalid severity."
            )

        if finding["status"] not in VALID_STATUSES:
            raise ValidationError(
                f"{description} has an invalid status."
            )

        for field in (
            "check_id",
            "rule_id",
            "title",
            "description",
            "subject",
            "recommendation",
        ):
            _require_nonempty_string(
                finding[field],
                f"{description} {field}",
            )

        severity_counts[severity] += 1

    if summary["total"] != len(findings):
        raise ValidationError(
            "Summary total does not match the number of findings."
        )

    for severity, count in severity_counts.items():
        if summary[severity] != count:
            raise ValidationError(
                f"Summary count for '{severity}' does not "
                "match the findings."
            )

    if "notes" in report and not isinstance(report["notes"], list):
        raise ValidationError(
            "Report notes must be a list."
        )

    if "notes" in report:
        for note in report["notes"]:
            _require_nonempty_string(note, "Report note")


def load_repository_config(path: Path) -> dict:
    """Load and validate repository configuration from JSON."""

    try:
        config = json.loads(
            path.read_text(encoding="utf-8")
        )
    except (
        OSError,
        json.JSONDecodeError,
        UnicodeDecodeError,
    ) as exc:
        raise ValidationError(
            f"Unable to load configuration: {exc}"
        ) from exc

    validate_repository_config(config)

    return config