"""Structured logging configuration with automatic sensitive-data redaction."""

import json
import logging
from datetime import datetime, timezone

from backend.app.utils.security import redact_sensitive_data, redact_text


class SensitiveDataRedactingFilter(logging.Filter):
    """Log filter that redacts tokens, passwords, and private keys before output."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = redact_sensitive_data(record.args)
            elif isinstance(record.args, tuple):
                record.args = tuple(redact_sensitive_data(arg) for arg in record.args)
        return True


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON with UTC timestamps."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        extra_fields = getattr(record, "structured_data", None)
        if isinstance(extra_fields, dict):
            payload["data"] = redact_sensitive_data(extra_fields)
        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> logging.Logger:
    """Configure application logger with structured JSON formatting and redaction."""
    logger = logging.getLogger("live_security_guard")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(StructuredJsonFormatter())
        handler.addFilter(SensitiveDataRedactingFilter())
        logger.addHandler(handler)
    logger.propagate = False
    return logger

