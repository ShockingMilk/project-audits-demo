"""Markdown report generation."""

from audit.reporting.sanitization import (
    escape_markdown,
    markdown_code,
)


def render_markdown(report: dict) -> str:
    """Render a validated audit report as Markdown."""

    audit = report["audit"]
    summary = report["summary"]
    findings = report["findings"]

    lines = [
        "# Repository Audit Report",
        "",
        f"**Repository:** {escape_markdown(audit['repository'])}",
        f"**Audit ID:** {markdown_code(audit['audit_id'])}",
        f"**Started:** {escape_markdown(audit['started_at'])}",
        f"**Completed:** {escape_markdown(audit['completed_at'])}",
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
                f"### {escape_markdown(finding['title'])}",
                "",
                f"- ID: {markdown_code(finding['finding_id'])}",
                f"- Rule: {markdown_code(finding['rule_id'])}",
                f"- Severity: **{escape_markdown(finding['severity'])}**",
                f"- Status: {markdown_code(finding['status'])}",
                f"- Location: {escape_markdown(finding['subject'])}",
                "",
                escape_markdown(finding["description"]),
                "",
            ])

            recommendation = finding.get("recommendation", "")

            if recommendation:
                lines.extend([
                    "**Recommendation**",
                    "",
                    escape_markdown(recommendation),
                    "",
                ])

    return "\n".join(lines).rstrip() + "\n"