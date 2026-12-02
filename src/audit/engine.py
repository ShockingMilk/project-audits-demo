"""Static, read-only repository auditing engine."""

from datetime import datetime, timezone
from pathlib import Path
import re

from audit.identifiers import (
    generate_audit_id,
    generate_finding_id,
)
from audit.models import AuditResult, Finding


MAX_FILE_SIZE = 1_000_000

EXCLUDED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
}

SECRET_PATTERNS = [
    (
        "SEC-001",
        "Possible GitHub token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    ),
    (
        "SEC-002",
        "Possible AWS access key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "SEC-003",
        "Possible private key material",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
        ),
    ),
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_finding(
    check_id: str,
    rule_id: str,
    severity: str,
    title: str,
    description: str,
    subject: str,
    recommendation: str = "",
    discriminator: str = "",
    repository: str = "",
) -> Finding:

    namespaced_subject = (
        f"{repository}/{subject}"
        if repository
        else subject
    )

    return Finding(
        check_id=check_id,
        rule_id=rule_id,
        severity=severity,
        title=title,
        description=description,
        subject=subject,
        discriminator=discriminator,
        recommendation=recommendation,
        finding_id=generate_finding_id(
            check_id,
            namespaced_subject,
            discriminator or rule_id,
        ),
    )


def inspect_repository(
    name: str,
    root: Path,
) -> AuditResult:
    root = root.resolve()

    if not root.is_dir():
        raise FileNotFoundError(
            f"Repository directory does not exist: {root}"
        )

    started = utc_now()
    findings = []

    # -------------------------------------------------
    # 1. Repository structure
    # -------------------------------------------------

    if not (root / "README.md").is_file():
        findings.append(create_finding(
            "repository_structure",
            "STRUCT-001",
            "medium",
            "Missing README",
            "The repository does not contain a root README.md.",
            "README.md",
            "Add a README explaining the project and its usage.",
            repository=name,
        ))

    if not (root / ".gitignore").is_file():
        findings.append(create_finding(
            "repository_structure",
            "STRUCT-002",
            "low",
            "Missing Git ignore configuration",
            "The repository does not contain a .gitignore file.",
            ".gitignore",
            "Add appropriate ignore rules for generated and local files.",
            repository=name,
        ))

    # -------------------------------------------------
    # 2. Documentation
    # -------------------------------------------------

    if not (root / "LICENSE").is_file():
        findings.append(create_finding(
            "documentation",
            "DOC-001",
            "medium",
            "Missing license",
            "No root LICENSE file was found.",
            "LICENSE",
            "Add an appropriate software license.",
            repository=name,
        ))

    if not (root / "CONTRIBUTING.md").is_file():
        findings.append(create_finding(
            "documentation",
            "DOC-002",
            "low",
            "Missing contribution guidance",
            "No contribution guidelines were found.",
            "CONTRIBUTING.md",
            "Document the project's contribution process.",
            repository=name,
        ))

    # -------------------------------------------------
    # 3. Configuration
    # -------------------------------------------------

    if not (root / ".editorconfig").is_file():
        findings.append(create_finding(
            "configuration",
            "CONFIG-001",
            "informational",
            "Missing editor configuration",
            "No .editorconfig file was found.",
            ".editorconfig",
            "Consider providing consistent editor settings.",
            repository=name,
        ))

    # -------------------------------------------------
    # 4. GitHub Actions
    # -------------------------------------------------

    workflows = root / ".github" / "workflows"

    if not workflows.is_dir():
        findings.append(create_finding(
            "workflow",
            "CI-001",
            "medium",
            "Missing CI workflows",
            "No .github/workflows directory was found.",
            ".github/workflows",
            "Consider adding automated validation workflows.",
            repository=name,
        ))
    else:
        workflow_files = list(workflows.glob("*.yml"))
        workflow_files += list(workflows.glob("*.yaml"))

        if not workflow_files:
            findings.append(create_finding(
                "workflow",
                "CI-002",
                "medium",
                "No workflow definitions found",
                "The workflow directory contains no YAML workflows.",
                ".github/workflows",
                "Add an appropriate CI workflow.",
                repository=name,
            ))

    # -------------------------------------------------
    # 5. Security indicators
    # -------------------------------------------------

    for file_path in root.rglob("*"):
        # Only inspect regular files.
        if not file_path.is_file():
            continue

        try:
            # Use paths relative to the repository root.
            relative_path = file_path.relative_to(root)

            # Exclude known generated and dependency directories.
            if any(
                part in EXCLUDED_DIRECTORIES
                for part in relative_path.parts
            ):
                continue

            # Do not follow symlinks outside the repository.
            resolved_file = file_path.resolve()
            resolved_file.relative_to(root)

            if resolved_file.stat().st_size > MAX_FILE_SIZE:
                continue

            content = resolved_file.read_text(
                encoding="utf-8",
                errors="ignore",
            )

        except (OSError, ValueError):
            continue

        relative = relative_path.as_posix()

        for rule_id, title, pattern in SECRET_PATTERNS:
            if pattern.search(content):
                findings.append(create_finding(
                    "security",
                    rule_id,
                    "critical",
                    title,
                    (
                        "A pattern resembling sensitive credential material "
                        "was detected. The matched value is intentionally "
                        "excluded from this report."
                    ),
                    relative,
                    (
                        "Review the file, remove exposed material, and rotate "
                        "any credential that may be genuine."
                    ),
                    repository=name,
                ))

    completed = utc_now()

    return AuditResult(
        audit_id=generate_audit_id(),
        repository=name,
        started_at=started,
        completed_at=completed,
        findings=findings,
        source={
            "type": "local_directory",
            "inspection": "static_read_only",
        },
    )