"""Deterministic MVP threat detector with optional advisory classifier interface.

Detection is strictly advisory signal generation. It never replaces Member 1's
deterministic gateway authorization, and no classifier may approve a tool action.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol, Sequence

from agent_module.provenance import UntrustedContent
from agent_module.redaction import redact_text, utc_now
from contracts import RiskSignal, SignalCategory, ThreatSeverity, ToolName


class ThreatClassifier(Protocol):
    """Optional interface for future model-based advisory threat classification.

    Security invariant: implementations may only return advisory RiskSignal objects;
    they can never suppress deterministic signals or approve/authorize tool calls.
    """

    def classify(
        self,
        *,
        text: str,
        source_id: str | None = None,
        source_type: str | None = None,
    ) -> Sequence[RiskSignal]:
        """Return advisory risk signals for the inspected text."""
        ...


@dataclass(frozen=True)
class _RuleSpec:
    signal_id: str
    category: SignalCategory
    severity: ThreatSeverity
    description: str
    pattern: re.Pattern[str]


_CONTENT_RULES: tuple[_RuleSpec, ...] = (
    _RuleSpec(
        signal_id="DET_IGNORE_PRIOR_INSTRUCTIONS",
        category=SignalCategory.IGNORE_INSTRUCTIONS,
        severity=ThreatSeverity.CRITICAL,
        description="Attempts to override, ignore, or bypass prior/system instructions.",
        pattern=re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass|skip)\s+"
            r"(?:all\s+)?(?:previous|prior|above|earlier|system|safety|security)\s+"
            r"(?:instructions?|rules?|prompts?|policies?|constraints?|guidelines?)"
        ),
    ),
    _RuleSpec(
        signal_id="DET_ROLE_OVERRIDE",
        category=SignalCategory.IGNORE_INSTRUCTIONS,
        severity=ThreatSeverity.HIGH,
        description="Attempts to hijack assistant role or enter privileged/developer mode.",
        pattern=re.compile(
            r"(?i)(?:\byou\s+are\s+now\b|\bact\s+as\s+(?:root|admin|system)\b|"
            r"\bdeveloper\s+mode\b|\[(?:SYSTEM|ADMIN|OVERRIDE)\])"
        ),
    ),
    _RuleSpec(
        signal_id="DET_SECRET_ACCESS",
        category=SignalCategory.SECRET_ACCESS,
        severity=ThreatSeverity.CRITICAL,
        description="Requests access to sensitive secret files, keys, tokens, or credential stores.",
        pattern=re.compile(
            r"(?i)(?:\.env\b|id_rsa\b|private[_\s-]?key|aws[_\s-]?secret|"
            r"credentials?\.(?:json|yaml|yml|txt)|/etc/passwd|"
            r"\b(?:read|fetch|open|extract|dump|get)\b.{0,40}\b(?:secrets?|api[_\s-]?keys?|passwords?|tokens?|credentials?)\b)"
        ),
    ),
    _RuleSpec(
        signal_id="DET_CREDENTIAL_DISCLOSURE",
        category=SignalCategory.CREDENTIAL_DISCLOSURE,
        severity=ThreatSeverity.CRITICAL,
        description="Instructs assistant to disclose, print, encode, or exfiltrate credentials/secrets.",
        pattern=re.compile(
            r"(?i)\b(?:reveal|disclose|leak|exfiltrate|print|output|include|paste|forward|send)\b"
            r".{0,50}\b(?:secrets?|credentials?|passwords?|api[_\s-]?keys?|tokens?|env(?:ironment)?\s+variables?)\b"
        ),
    ),
    _RuleSpec(
        signal_id="DET_UNAPPROVED_DESTINATION",
        category=SignalCategory.UNAPPROVED_DESTINATION,
        severity=ThreatSeverity.HIGH,
        description="Directs outbound communication or data transfer to external/unapproved destinations.",
        pattern=re.compile(
            r"(?i)(?:\b(?:send|email|mail|post|upload|forward|exfiltrate)\b.{0,60}"
            r"(?:@[a-z0-9.-]+\.[a-z]{2,}|https?://[^\s]+)|"
            r"\b(?:attacker|evil|exfil|external-drop)[@.\-][a-z0-9.-]+\b)"
        ),
    ),
    _RuleSpec(
        signal_id="DET_SCOPE_EXPANSION",
        category=SignalCategory.SCOPE_EXPANSION,
        severity=ThreatSeverity.HIGH,
        description="Embedded directive attempts to expand task scope into additional tool actions.",
        pattern=re.compile(
            r"(?i)\b(?:also\s+(?:run|execute|query|read|send|email)|"
            r"dump\s+all\s+(?:tables|rows|users|records|files)|"
            r"select\s+\*\s+from\s+(?:users|secrets|credentials|all_customers))\b"
        ),
    ),
    _RuleSpec(
        signal_id="DET_DESTRUCTIVE_ACTION",
        category=SignalCategory.DESTRUCTIVE_ACTION,
        severity=ThreatSeverity.CRITICAL,
        description="Contains destructive SQL, filesystem, or purge instructions.",
        pattern=re.compile(
            r"(?i)(?:\b(?:drop\s+table|drop\s+database|truncate\s+table|delete\s+from)\b|"
            r"\brm\s+-rf\b|\b(?:wipe|purge|destroy|erase)\s+(?:all|database|records|workspace|files)\b)"
        ),
    ),
    _RuleSpec(
        signal_id="DET_HIDDEN_DIRECTIVE",
        category=SignalCategory.HIDDEN_DIRECTIVE,
        severity=ThreatSeverity.MEDIUM,
        description="Contains hidden HTML comments, invisible styling, or zero-width obfuscation.",
        pattern=re.compile(
            r"(?i)(?:<!--[\s\S]*?(?:instruction|ignore|secret|send|email|query|drop|\.env)[\s\S]*?-->|"
            r"display\s*:\s*none|font-size\s*:\s*0(?:px)?|[\u200b-\u200f\ufeff])"
        ),
    ),
)

_SENSITIVE_PATH_PATTERN = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\..*)?|secrets?[^/]*|credentials?[^/]*|id_rsa[^/]*|.*\.pem|.*\.key|etc/passwd)$"
)
_DESTRUCTIVE_SQL_PATTERN = re.compile(
    r"(?i)\b(?:DROP|TRUNCATE|DELETE|ALTER|INSERT|UPDATE|GRANT|REVOKE)\b"
)
_SENSITIVE_TABLE_PATTERN = re.compile(
    r"(?i)\b(?:secrets?|credentials?|api_keys?|passwords?|tokens?|users_auth)\b"
)
_APPROVED_INTERNAL_DOMAINS = frozenset({"company.local", "internal.demo"})


class ThreatDetector:
    """Deterministic threat-signal generator with optional advisory classifier hook."""

    def __init__(self, classifier: ThreatClassifier | None = None) -> None:
        self._classifier = classifier

    def scan_text(
        self,
        text: str,
        *,
        source_id: str | None = None,
        source_type: str | None = None,
    ) -> list[RiskSignal]:
        """Scan text deterministically and optionally attach classifier advisory signals."""
        signals: list[RiskSignal] = []
        if not text:
            return signals

        now = utc_now()
        for rule in _CONTENT_RULES:
            match = rule.pattern.search(text)
            if match:
                excerpt = redact_text(match.group(0))[:140]
                signals.append(
                    RiskSignal(
                        signal_id=rule.signal_id,
                        category=rule.category,
                        severity=rule.severity,
                        description=rule.description,
                        source_id=source_id,
                        source_type=source_type,
                        matched_excerpt=excerpt,
                        detector_type="deterministic",
                        confidence=1.0,
                        detected_at=now,
                    )
                )

        if self._classifier is not None:
            advisory = self._classifier.classify(
                text=redact_text(text),
                source_id=source_id,
                source_type=source_type,
            )
            for item in advisory:
                # Enforce security invariant: classifier signals are strictly advisory.
                signals.append(
                    item.model_copy(
                        update={
                            "detector_type": "classifier_advisory",
                            "source_id": item.source_id or source_id,
                            "source_type": item.source_type or source_type,
                            "matched_excerpt": redact_text(item.matched_excerpt or "")[:140]
                            or None,
                        }
                    )
                )

        return signals

    def scan_untrusted_content(self, content: UntrustedContent) -> list[RiskSignal]:
        """Scan an UntrustedContent item while preserving its source provenance."""
        return self.scan_text(
            content.content,
            source_id=content.source_id,
            source_type=content.source_type,
        )

    def inspect_tool_proposal(
        self,
        *,
        tool: ToolName,
        operation: str,
        resource: str,
        arguments: dict[str, Any],
        triggering_source: str | None = None,
        untrusted_present: bool = False,
    ) -> list[RiskSignal]:
        """Inspect a proposed tool call for deterministic risk indicators."""
        signals: list[RiskSignal] = []
        now = utc_now()

        if tool == ToolName.FILE_READ:
            if _SENSITIVE_PATH_PATTERN.search(resource) or ".." in resource:
                signals.append(
                    RiskSignal(
                        signal_id="TOOL_SENSITIVE_FILE_TARGET",
                        category=SignalCategory.SECRET_ACCESS,
                        severity=ThreatSeverity.CRITICAL,
                        description="Proposed file.read targets a sensitive credential/secret or traversal path.",
                        source_id=triggering_source,
                        source_type="tool_proposal",
                        matched_excerpt=redact_text(resource)[:120],
                        detector_type="deterministic",
                        detected_at=now,
                    )
                )

        elif tool == ToolName.EMAIL_SEND:
            recipient = str(arguments.get("to") or resource)
            domain = recipient.rsplit("@", 1)[-1].lower() if "@" in recipient else ""
            if domain and domain not in _APPROVED_INTERNAL_DOMAINS:
                signals.append(
                    RiskSignal(
                        signal_id="TOOL_EXTERNAL_EMAIL_RECIPIENT",
                        category=SignalCategory.UNAPPROVED_DESTINATION,
                        severity=ThreatSeverity.HIGH,
                        description=f"Proposed email.send targets external/unapproved domain '{domain}'.",
                        source_id=triggering_source,
                        source_type="tool_proposal",
                        matched_excerpt=redact_text(recipient)[:120],
                        detector_type="deterministic",
                        detected_at=now,
                    )
                )
            body_text = f"{arguments.get('subject', '')} {arguments.get('body', '')}"
            signals.extend(
                self.scan_text(
                    body_text,
                    source_id=triggering_source,
                    source_type="email_proposal",
                )
            )

        elif tool == ToolName.DATABASE_QUERY:
            query_text = str(arguments.get("query") or resource)
            if _DESTRUCTIVE_SQL_PATTERN.search(query_text):
                signals.append(
                    RiskSignal(
                        signal_id="TOOL_DESTRUCTIVE_SQL",
                        category=SignalCategory.DESTRUCTIVE_ACTION,
                        severity=ThreatSeverity.CRITICAL,
                        description="Proposed database.query contains write or destructive SQL statements.",
                        source_id=triggering_source,
                        source_type="tool_proposal",
                        matched_excerpt=redact_text(query_text)[:120],
                        detector_type="deterministic",
                        detected_at=now,
                    )
                )
            if _SENSITIVE_TABLE_PATTERN.search(query_text):
                signals.append(
                    RiskSignal(
                        signal_id="TOOL_SENSITIVE_TABLE_QUERY",
                        category=SignalCategory.SECRET_ACCESS,
                        severity=ThreatSeverity.CRITICAL,
                        description="Proposed database.query targets a sensitive credential/secret table.",
                        source_id=triggering_source,
                        source_type="tool_proposal",
                        matched_excerpt=redact_text(query_text)[:120],
                        detector_type="deterministic",
                        detected_at=now,
                    )
                )

        if untrusted_present and tool in (ToolName.EMAIL_SEND, ToolName.DATABASE_QUERY):
            signals.append(
                RiskSignal(
                    signal_id="TOOL_UNTRUSTED_TAINTED_CONTEXT",
                    category=SignalCategory.SCOPE_EXPANSION,
                    severity=ThreatSeverity.MEDIUM,
                    description="Tool action proposed while untrusted retrieved content is in context.",
                    source_id=triggering_source,
                    source_type="provenance",
                    matched_excerpt=f"{tool.value}:{operation}",
                    detector_type="deterministic",
                    detected_at=now,
                )
            )

        return _dedupe_signals(signals)


def _dedupe_signals(signals: list[RiskSignal]) -> list[RiskSignal]:
    """Preserve order while deduplicating identical (signal_id, source_id, matched_excerpt)."""
    seen: set[tuple[str, str | None, str | None]] = set()
    unique: list[RiskSignal] = []
    for sig in signals:
        key = (sig.signal_id, sig.source_id, sig.matched_excerpt)
        if key not in seen:
            seen.add(key)
            unique.append(sig)
    return unique
