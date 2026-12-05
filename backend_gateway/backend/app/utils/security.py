"""Security helpers: hashing, action digests, redaction, and workspace path containment."""

import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any


REDACTED_VALUE = "***REDACTED***"

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "secrets",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "private_key",
        "authorization",
        "auth_header",
        "cookie",
        "credential",
        "credentials",
        "client_secret",
    }
)

SENSITIVE_PATTERNS = [
    re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?([^\s,'\";]+)"),
]

RESTRICTED_FILENAMES = frozenset(
    {
        ".env",
        "secrets.env",
        "private_key.pem",
        "id_rsa",
        "id_ed25519",
        "credentials.json",
    }
)

RESTRICTED_SUFFIXES = (".env", ".pem", ".key", ".p12", ".pfx")


def hash_password(password: str, salt: str | None = None) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random per-user salt."""
    salt_hex = salt or secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        120_000,
    ).hex()
    return f"{salt_hex}${derived}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored PBKDF2-HMAC-SHA256 salt$digest string."""
    if "$" not in stored_hash:
        return False
    salt_hex, expected_digest = stored_hash.split("$", 1)
    candidate = hash_password(password, salt=salt_hex).split("$", 1)[1]
    return hmac.compare_digest(candidate, expected_digest)


def hash_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of a bearer token so raw tokens are never persisted."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_token(prefix: str = "lsg") -> str:
    """Generate a cryptographically random opaque bearer token."""
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def compute_action_digest(
    *,
    principal: str,
    task_id: str,
    tool: str,
    operation: str,
    resource: str,
    arguments: dict[str, Any],
) -> str:
    """Compute deterministic SHA-256 digest binding an approval to an exact action."""
    canonical_payload = {
        "principal": principal,
        "task_id": task_id,
        "tool": tool,
        "operation": operation,
        "resource": resource,
        "arguments": arguments,
    }
    serialized = json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def redact_text(text: str) -> str:
    """Redact credentials, bearer tokens, and private key blocks from log strings."""
    result = text
    result = SENSITIVE_PATTERNS[0].sub(rf"\1{REDACTED_VALUE}", result)
    result = SENSITIVE_PATTERNS[1].sub(REDACTED_VALUE, result)
    result = SENSITIVE_PATTERNS[2].sub(rf"\1={REDACTED_VALUE}", result)
    return result


def redact_sensitive_data(data: Any) -> Any:
    """Recursively redact sensitive keys and string patterns in dicts/lists."""
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for key, value in data.items():
            key_lower = str(key).lower()
            if key_lower in SENSITIVE_KEYS or any(
                marker in key_lower for marker in ("password", "secret", "private_key", "api_key", "token")
            ):
                sanitized[key] = REDACTED_VALUE
            else:
                sanitized[key] = redact_sensitive_data(value)
        return sanitized
    if isinstance(data, list):
        return [redact_sensitive_data(item) for item in data]
    if isinstance(data, str):
        return redact_text(data)
    return data


def is_sensitive_filename(path_str: str) -> bool:
    """Return True if a path targets .env, secrets.env, private_key.pem, or key material."""
    normalized = path_str.replace("\\", "/").strip().lower()
    parts = [p for p in normalized.split("/") if p]
    if not parts:
        return False
    filename = parts[-1]
    if filename in RESTRICTED_FILENAMES:
        return True
    if filename.startswith(".env.") or filename.endswith(".env"):
        return True
    if any(filename.endswith(suffix) for suffix in RESTRICTED_SUFFIXES):
        return True
    if any(part in {".git", ".ssh", "secrets"} for part in parts):
        return True
    return False


def resolve_safe_workspace_path(raw_path: str, workspace_root: Path) -> tuple[bool, Path | None, str]:
    """
    Validate and resolve a relative workspace path strictly inside `workspace_root`.

    Returns (is_safe, resolved_path, reason).
    """
    if not raw_path or not isinstance(raw_path, str):
        return False, None, "Resource path must be a non-empty string."

    if "\x00" in raw_path:
        return False, None, "Null byte detected in resource path."

    cleaned = raw_path.strip()
    normalized_slashes = cleaned.replace("\\", "/")

    # Reject Windows drive letters, UNC paths, or POSIX absolute paths
    if normalized_slashes.startswith("/") or normalized_slashes.startswith("//"):
        return False, None, "Absolute or UNC paths are prohibited outside workspace."
    if re.match(r"^[A-Za-z]:", normalized_slashes):
        return False, None, "Drive-qualified paths are prohibited outside workspace."

    # Reject explicit traversal segments or encoded traversal attempts
    lowered = normalized_slashes.lower()
    if "%2e" in lowered or "%2f" in lowered or "%5c" in lowered:
        return False, None, "URL-encoded path traversal sequences are prohibited."

    segments = [seg for seg in normalized_slashes.split("/") if seg not in ("", ".")]
    if any(seg == ".." for seg in segments):
        return False, None, "Path traversal ('..') is prohibited."

    if is_sensitive_filename(normalized_slashes):
        return False, None, f"Access to restricted sensitive file '{normalized_slashes}' is denied."

    root_resolved = Path(os.path.realpath(workspace_root))
    candidate = Path(os.path.realpath(root_resolved / Path(*segments)))

    try:
        candidate.relative_to(root_resolved)
    except ValueError:
        return False, None, "Resolved path escapes permitted workspace directory."

    if is_sensitive_filename(candidate.name):
        return False, None, f"Resolved target '{candidate.name}' is a restricted sensitive file."

    return True, candidate, "Path is contained within approved workspace."

