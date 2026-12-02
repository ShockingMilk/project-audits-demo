"""Deterministic audit identifiers."""

import hashlib
import json


def generate_finding_id(
    check_id: str,
    subject: str,
    discriminator: str = "",
) -> str:
    payload = {
        "check_id": check_id,
        "subject": subject.strip().replace("\\", "/").lower(),
        "discriminator": discriminator.strip().lower(),
    }

    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    )

    digest = hashlib.sha256(
        canonical.encode("utf-8")
    ).hexdigest()

    return f"F-{digest[:16].upper()}"


def generate_audit_id() -> str:
    """Generate a unique audit identifier."""

    from datetime import datetime, timezone
    from uuid import uuid4

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%dT%H%M%SZ")

    return f"A-{timestamp}-{uuid4().hex[:8].upper()}"