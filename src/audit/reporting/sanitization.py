"""Report sanitization utilities."""

import re


SECRET_PATTERNS = (
    (
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        "[REDACTED]",
    ),
    (
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED]",
    ),
    (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED]",
    ),
    (
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
        ),
        "[REDACTED PRIVATE KEY]",
    ),
)


def sanitize_text(value: str) -> str:
    """Remove recognized sensitive values from text."""

    if not isinstance(value, str):
        raise TypeError("sanitize_text expects a string.")

    for pattern, replacement in SECRET_PATTERNS:
        value = pattern.sub(replacement, value)

    return value


def sanitize_value(value):
    """Recursively sanitize strings in JSON-compatible data."""

    if isinstance(value, str):
        return sanitize_text(value)

    if isinstance(value, list):
        return [sanitize_value(item) for item in value]

    if isinstance(value, dict):
        return {
            key: sanitize_value(item)
            for key, item in value.items()
        }

    return value


def sanitize_report(report: dict) -> dict:
    """Return a sanitized copy without modifying the original report."""

    return sanitize_value(report)


def escape_markdown(value: str) -> str:
    """Escape Markdown punctuation while preserving redaction markers."""

    value = sanitize_text(value)

    # Protect redaction markers from Markdown escaping.
    private_key_marker = "\x00REDACTED_PRIVATE_KEY\x00"
    standard_marker = "\x00REDACTED\x00"

    value = value.replace(
        "[REDACTED PRIVATE KEY]",
        private_key_marker,
    )
    value = value.replace(
        "[REDACTED]",
        standard_marker,
    )

    # Prevent user-controlled newlines or control characters from
    # creating additional Markdown blocks or headings.
    value = " ".join(value.split())

    value = re.sub(
        r"([\\`*_{}\[\]<>()#+\-.!|~])",
        r"\\\1",
        value,
    )

    # Restore the intended, readable redaction markers.
    value = value.replace(
        private_key_marker,
        "[REDACTED PRIVATE KEY]",
    )
    value = value.replace(
        standard_marker,
        "[REDACTED]",
    )

    return value


def markdown_code(value: str) -> str:
    """Safely format untrusted text as an inline code span."""

    value = sanitize_text(value)
    value = " ".join(value.split())

    backtick_runs = re.findall(r"`+", value)
    delimiter = "`" * (
        max((len(run) for run in backtick_runs), default=0) + 1
    )

    if value.startswith((" ", "`")) or value.endswith((" ", "`")):
        value = f" {value} "

    return f"{delimiter}{value}{delimiter}"