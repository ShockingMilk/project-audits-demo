"""Markdown report generation."""

from audit.reporting.sanitization import sanitize_text


def render_markdown(report: dict) -> str:

    audit = report["audit"]
    summary = report["summary"]
    findings = report["findings"]

    lines = [
        "# Repository Audit Report",
        "",
        f"**Repository:** {sanitize_text(audit['repository'])}",
        f"**Audit ID:** `{audit['audit_id']}`",
        f"**Started:** {audit['started_at']}",
        f"**Completed:** {audit['completed_at']}",
        "",
        "## Summary",
        "",
        f"- Total findings: {summary['total']}",
    ]

    for severity in (
        "critical",
        "high",
        "medium",
        "low",
        "informational",
    ):
        lines.append(
            f"- {severity.title()}: {summary[severity]}"
        )

    lines.extend(["", "## Findings", ""])

    if not findings:
        lines.append("No findings detected.")
    else:
        for finding in findings:
            lines.extend([
                f"### {sanitize_text(finding['title'])}",
                "",
                f"- ID: `{finding['finding_id']}`",
                f"- Rule: `{finding['rule_id']}`",
                f"- Severity: **{finding['severity']}**",
                f"- Status: `{finding['status']}`",
                f"- Location: `{sanitize_text(finding['subject'])}`",
                "",
                sanitize_text(finding["description"]),
                "",
            ])

            if finding.get("recommendation"):
                lines.extend([
                    "**Recommendation**",
                    "",
                    sanitize_text(finding["recommendation"]),
                    "",
                ])

    return "\n".join(lines).rstrip() + "\n"