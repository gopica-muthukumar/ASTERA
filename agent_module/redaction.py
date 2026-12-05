"""UTC timestamp and secret-redaction utilities (delegates to shared contracts.redaction)."""

from __future__ import annotations

from contracts.redaction import (
    REDACTED_PLACEHOLDER,
    redact_secrets,
    redact_text,
    utc_now,
    utc_now_iso,
)

__all__ = [
    "REDACTED_PLACEHOLDER",
    "redact_secrets",
    "redact_text",
    "utc_now",
    "utc_now_iso",
]
