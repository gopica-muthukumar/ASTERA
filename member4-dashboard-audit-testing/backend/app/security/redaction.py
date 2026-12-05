"""Deterministic secret and decoy redaction utilities.

Security invariant:
- Raw API keys, OAuth tokens, passwords, private keys, and decoy payloads MUST
  never be persisted to SQLite/PostgreSQL, emitted to logs, or sent to the UI.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

SENSITIVE_KEY_NAMES = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "refresh_token",
    "oauth_token",
    "id_token",
    "api_key",
    "apikey",
    "x_api_key",
    "private_key",
    "ssh_key",
    "authorization",
    "auth_header",
    "cookie",
    "set_cookie",
    "credential",
    "credentials",
    "decoy_payload",
    "decoy_content",
    "decoy_secret",
    "honeytoken",
    "honey_token",
    "connection_string",
}

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\bBasic\s+[A-Za-z0-9+/=]{8,}\b", re.IGNORECASE), "Basic [REDACTED_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{16,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (
        re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://)[^:\s/@]+:[^@\s]+@"),
        r"\1[REDACTED_CREDENTIALS]@",
    ),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|password|passwd|secret|oauth[_-]?token|access[_-]?token|refresh[_-]?token|private[_-]?key)\b\s*[:=]\s*['\"]?([^\s'\",;}{]+)['\"]?"
        ),
        r"\1=[REDACTED]",
    ),
]


def redact_text(value: str) -> tuple[str, bool]:
    """Redact known secret formats from free text. Returns (redacted_text, changed)."""
    if not value:
        return value, False
    updated = value
    changed = False
    for pattern, replacement in _SECRET_PATTERNS:
        next_val, count = pattern.subn(replacement, updated)
        if count > 0:
            changed = True
            updated = next_val
    return updated, changed


def redact_value(value: Any, key_hint: str | None = None) -> tuple[Any, bool]:
    """Recursively redact secrets and decoy contents from nested dicts/lists/strings."""
    if key_hint is not None:
        normalized_key = key_hint.strip().lower().replace("-", "_")
        if normalized_key in SENSITIVE_KEY_NAMES or any(
            marker in normalized_key
            for marker in ("secret", "password", "token", "private_key", "api_key", "decoy_content", "decoy_payload")
        ):
            return "[REDACTED]", True

    if isinstance(value, dict):
        redacted_dict: dict[str, Any] = {}
        any_changed = False
        for k, v in value.items():
            redacted_v, changed = redact_value(v, key_hint=str(k))
            redacted_dict[str(k)] = redacted_v
            any_changed = any_changed or changed
        return redacted_dict, any_changed

    if isinstance(value, list):
        redacted_list: list[Any] = []
        any_changed = False
        for item in value:
            redacted_item, changed = redact_value(item)
            redacted_list.append(redacted_item)
            any_changed = any_changed or changed
        return redacted_list, any_changed

    if isinstance(value, str):
        return redact_text(value)

    return value, False


def compute_canonical_payload_hash(
    *,
    request_id: str,
    tool: str,
    operation: str,
    resource: str,
    arguments_redacted: dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 digest binding an approval to its exact action payload."""
    canonical = json.dumps(
        {
            "request_id": request_id,
            "tool": tool,
            "operation": operation,
            "resource": resource,
            "arguments_redacted": arguments_redacted,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
