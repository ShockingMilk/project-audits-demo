"""Report sanitization utilities."""

import re


def sanitize_text(value: str) -> str:
    """Remove common sensitive values from report text."""

    value = re.sub(
        r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
        "[REDACTED]",
        value,
    )

    value = re.sub(
        r"\bAKIA[0-9A-Z]{16}\b",
        "[REDACTED]",
        value,
    )

    value = re.sub(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        "[REDACTED PRIVATE KEY]",
        value,
    )

    return value