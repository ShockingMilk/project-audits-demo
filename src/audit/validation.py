"""Configuration and report validation."""

import json
from pathlib import Path

from audit.models import (
    VALID_SEVERITIES,
    VALID_STATUSES,
)


class ValidationError(Exception):
    """Raised when audit data is invalid."""


def validate_repository_config(
    config: dict,
) -> None:
    if not isinstance(config, dict):
        raise ValidationError(
            "Configuration must be an object."
        )

    repositories = config.get("repositories")

    if not isinstance(repositories, list):
        raise ValidationError(
            "'repositories' must be a list."
        )

    names = set()

    for repository in repositories:
        if not isinstance(repository, dict):
            raise ValidationError(
                "Repository entries must be objects."
            )

        name = repository.get("name")
        path = repository.get("path")

        if not isinstance(name, str) or not name.strip():
            raise ValidationError(
                "Every repository requires a name."
            )

        if name in names:
            raise ValidationError(
                f"Duplicate repository name: {name}"
            )

        names.add(name)

        if not isinstance(path, str) or not path.strip():
            raise ValidationError(
                f"Repository '{name}' requires a path."
            )

        if repository.get("enabled", True) not in (True, False):
            raise ValidationError(
                f"Invalid enabled value for '{name}'."
            )


def validate_report(report: dict) -> None:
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

    if not isinstance(report["findings"], list):
        raise ValidationError(
            "'findings' must be a list."
        )

    for finding in report["findings"]:
        if finding.get("severity") not in VALID_SEVERITIES:
            raise ValidationError(
                "Invalid finding severity."
            )

        if finding.get("status") not in VALID_STATUSES:
            raise ValidationError(
                "Invalid finding status."
            )

        if not finding.get("finding_id"):
            raise ValidationError(
                "Finding identifier is required."
            )


def load_repository_config(path: Path) -> dict:
    try:
        config = json.loads(
            path.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(
            f"Unable to load configuration: {exc}"
        ) from exc

    validate_repository_config(config)

    return config