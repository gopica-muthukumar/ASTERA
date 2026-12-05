"""Shared deterministic secret/decoy redaction and UTC timestamp utilities."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED]"

SENSITIVE_KEY_NAMES = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "secret_key",
        "client_secret",
        "db_password",
        "token",
        "access_token",
        "refresh_token",
        "oauth_token",
        "id_token",
        "auth_token",
        "api_key",
        "apikey",
        "x_api_key",
        "access_key",
        "private_key",
        "ssh_key",
        "authorization",
        "auth_header",
        "cookie",
        "set_cookie",
        "credential",
        "credentials",
        "connection_string",
        "dsn",
        "ssn",
        "bearer",
        "decoy_payload",
        "decoy_content",
        "decoy_secret",
        "honeytoken",
        "honey_token",
    }
)

_SENSITIVE_KEY_MARKERS = (
    "password",
    "passwd",
    "secret",
    "private_key",
    "api_key",
    "apikey",
    "token",
    "credential",
    "connection_string",
    "decoy_content",
    "decoy_payload",
)

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.IGNORECASE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{8,}\b", re.IGNORECASE),
        "Basic [REDACTED_TOKEN]",
    ),
    (re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (
        re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://)[^:\s/@]+:[^@\s]+@"
        ),
        r"\1[REDACTED_CREDENTIALS]@",
    ),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|secret(?:[_-]?key)?|password|passwd|oauth[_-]?token|access[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret|auth[_-]?token|storage[_-]?token)\b(\s*[:=]\s*['\"]?)([^\s'\",;}{]+)(['\"]?)"
        ),
        r"\1\2[REDACTED]\4",
    ),
)


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime) -> datetime:
    """Normalize any datetime to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return utc_now().isoformat()


def redact_text_with_flag(text: str, extra_secrets: tuple[str, ...] = ()) -> tuple[str, bool]:
    """Redact credentials, tokens, and private keys from text; return (redacted, changed)."""
    if not text:
        return text, False
    updated = text
    changed = False
    for secret in extra_secrets:
        if secret and len(secret) >= 4 and secret in updated:
            updated = updated.replace(secret, REDACTED_PLACEHOLDER)
            changed = True
    for pattern, replacement in _SECRET_PATTERNS:
        next_val, count = pattern.subn(replacement, updated)
        if count > 0:
            changed = True
            updated = next_val
    return updated, changed


def redact_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Redact credentials, tokens, and private keys from text."""
    redacted, _ = redact_text_with_flag(text, extra_secrets=extra_secrets)
    return redacted


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower().replace("-", "_")
    return normalized in SENSITIVE_KEY_NAMES or any(
        marker in normalized for marker in _SENSITIVE_KEY_MARKERS
    )


def redact_value_with_flag(
    value: Any,
    *,
    key_hint: str | None = None,
    extra_secrets: tuple[str, ...] = (),
) -> tuple[Any, bool]:
    """Recursively redact sensitive keys and string patterns; return (redacted, changed)."""
    if key_hint is not None and _is_sensitive_key(key_hint):
        return REDACTED_PLACEHOLDER, True

    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        any_changed = False
        for k, v in value.items():
            redacted_v, changed = redact_value_with_flag(
                v, key_hint=str(k), extra_secrets=extra_secrets
            )
            sanitized[str(k)] = redacted_v
            any_changed = any_changed or changed
        return sanitized, any_changed

    if isinstance(value, (list, tuple)):
        items: list[Any] = []
        any_changed = False
        for item in value:
            redacted_item, changed = redact_value_with_flag(item, extra_secrets=extra_secrets)
            items.append(redacted_item)
            any_changed = any_changed or changed
        return items, any_changed

    if isinstance(value, str):
        return redact_text_with_flag(value, extra_secrets=extra_secrets)

    return value, False


def redact_secrets(value: Any, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Recursively redact secrets in strings, dicts, and lists."""
    redacted, _ = redact_value_with_flag(value, extra_secrets=extra_secrets)
    return redacted

