"""UTC timestamp helpers and secret/PII redaction utilities.

All persisted audit records, incident summaries, and model-facing responses
must pass through redaction so raw secrets never enter logs, DB rows, or context.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "authorization",
    "auth_header",
    "cookie",
    "credential",
    "connection_string",
    "dsn",
    "ssn",
    "client_secret",
    "bearer",
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        REDACTED,
    ),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{8,}\b", re.IGNORECASE), f"Bearer {REDACTED}"),
    (re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{12,}\b"), REDACTED),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), REDACTED),
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/]+:)([^@\s]+)(@)"), rf"\1{REDACTED}\3"),
    (
        re.compile(
            r"(?im)^(\s*[A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD|PASS|DSN|CREDENTIAL)[A-Z0-9_]*\s*=\s*)(.+)$"
        ),
        rf"\1{REDACTED}",
    ),
)


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime) -> datetime:
    """Normalize any datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_utc_iso(dt: datetime) -> str:
    """Serialize a datetime to canonical UTC ISO-8601 string."""
    return ensure_utc(dt).isoformat()


def parse_utc_iso(raw: str) -> datetime:
    """Parse an ISO-8601 string into timezone-aware UTC datetime."""
    return ensure_utc(datetime.fromisoformat(raw))


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    return any(part in lowered for part in _SENSITIVE_KEY_PARTS)


def redact_string(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Scrub secret patterns and explicit sensitive strings from text."""
    result = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4 and secret in result:
            result = result.replace(secret, REDACTED)
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_value(value: Any, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Recursively redact sensitive fields and inline secret tokens from structures."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if _is_sensitive_key(key_str):
                sanitized[key_str] = REDACTED
            else:
                sanitized[key_str] = redact_value(item, extra_secrets=extra_secrets)
        return sanitized
    if isinstance(value, list):
        return [redact_value(item, extra_secrets=extra_secrets) for item in value]
    if isinstance(value, tuple):
        return [redact_value(item, extra_secrets=extra_secrets) for item in value]
    if isinstance(value, str):
        return redact_string(value, extra_secrets=extra_secrets)
    return value
