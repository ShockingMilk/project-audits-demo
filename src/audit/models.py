"""Core audit data models."""

from dataclasses import dataclass, field
from typing import Any


VALID_STATUSES = {
    "open",
    "in_progress",
    "resolved",
    "accepted",
    "not_applicable",
}

VALID_SEVERITIES = {
    "critical",
    "high",
    "medium",
    "low",
    "informational",
}


@dataclass
class Finding:
    check_id: str
    rule_id: str
    severity: str
    title: str
    description: str
    subject: str
    discriminator: str = ""
    recommendation: str = ""
    status: str = "open"
    finding_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "check_id": self.check_id,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "subject": self.subject,
            "recommendation": self.recommendation,
            "status": self.status,
        }


@dataclass
class AuditResult:
    audit_id: str
    repository: str
    started_at: str
    completed_at: str
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    source: dict[str, Any] = field(default_factory=dict)

    def summary(self) -> dict[str, int]:
        result = {
            "total": len(self.findings),
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
        }

        for finding in self.findings:
            if finding.severity in result:
                result[finding.severity] += 1

        return result

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "audit": {
                "audit_id": self.audit_id,
                "repository": self.repository,
                "started_at": self.started_at,
                "completed_at": self.completed_at,
            },
            "source": self.source,
            "summary": self.summary(),
            "findings": [
                finding.to_dict()
                for finding in self.findings
            ],
            "notes": self.notes,
        }