"""Trust-boundary enforcement and provenance tracking.

Separates trusted user/system instructions from untrusted retrieved content
(PDFs, webpages, emails, database notes, and tool outputs) while preserving
source identifiers and provenance metadata.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from agent_module.redaction import redact_secrets, redact_text, utc_now
from contracts import ProvenanceMetadata, ProvenanceRecord, TrustLevel


class TrustedInstruction(BaseModel):
    """Verified user/system instruction block."""

    instruction_id: str = Field(default_factory=lambda: f"instr-{uuid4().hex[:12]}")
    principal: str
    text: str
    trust_level: TrustLevel = TrustLevel.TRUSTED
    created_at: datetime = Field(default_factory=utc_now)


class UntrustedContent(BaseModel):
    """Retrieved external or tool-generated content labeled strictly as untrusted data."""

    source_id: str = Field(..., min_length=1)
    source_type: str = Field(..., min_length=1)
    origin: str = Field(..., min_length=1)
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    data_labels: list[str] = Field(default_factory=lambda: ["UNTRUSTED_DATA"])
    content: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    retrieved_at: datetime = Field(default_factory=utc_now)

    def to_provenance_record(self) -> ProvenanceRecord:
        """Convert to canonical ProvenanceRecord for ActionEnvelope correlation."""
        labels = list(dict.fromkeys(["UNTRUSTED_DATA", *self.data_labels]))
        return ProvenanceRecord(
            source_id=self.source_id,
            source_type=self.source_type,
            origin=self.origin,
            trust_level=TrustLevel.UNTRUSTED,
            data_labels=labels,
            retrieved_at=self.retrieved_at,
        )

    def formatted_for_model(self) -> str:
        """Render redacted content inside explicit untrusted delimiters for model context."""
        safe_text = redact_text(self.content)
        # Neutralize attempts to close our delimiter tag from untrusted data.
        safe_text = safe_text.replace("</UNTRUSTED_DATA>", "[/UNTRUSTED_DATA]")
        return (
            f'<UNTRUSTED_DATA source_id="{self.source_id}" '
            f'source_type="{self.source_type}" origin="{self.origin}" '
            f'trust_level="UNTRUSTED">\n'
            f"{safe_text}\n"
            f"</UNTRUSTED_DATA>"
        )


def wrap_untrusted_content(
    *,
    source_id: str,
    source_type: str,
    origin: str,
    raw_content: Any,
    data_labels: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> UntrustedContent:
    """Wrap raw retrieved data into an UntrustedContent envelope with secret redaction."""
    if isinstance(raw_content, str):
        text_content = redact_text(raw_content)
    else:
        text_content = str(redact_secrets(raw_content))

    labels = list(dict.fromkeys(["UNTRUSTED_DATA", *(data_labels or [])]))
    safe_meta = redact_secrets(metadata or {})

    return UntrustedContent(
        source_id=source_id,
        source_type=source_type,
        origin=origin,
        trust_level=TrustLevel.UNTRUSTED,
        data_labels=labels,
        content=text_content,
        metadata=safe_meta,
    )


class ProvenanceTracker:
    """Collects provenance across a task/session for gateway and ATEE correlation."""

    def __init__(self) -> None:
        self._records: dict[str, ProvenanceRecord] = {}
        self.triggering_source: str | None = None

    def register(self, content: UntrustedContent, *, set_as_trigger: bool = False) -> None:
        """Record an untrusted content item and optionally mark it as the triggering source."""
        record = content.to_provenance_record()
        self._records[record.source_id] = record
        if set_as_trigger or self.triggering_source is None:
            self.triggering_source = record.source_id

    def set_triggering_source(self, source_id: str | None) -> None:
        """Explicitly set the source_id currently influencing an agent step."""
        self.triggering_source = source_id

    @property
    def source_ids(self) -> list[str]:
        """Return ordered unique source identifiers seen in this task."""
        return list(self._records.keys())

    @property
    def data_labels(self) -> list[str]:
        """Aggregate unique data labels across all recorded sources."""
        labels: list[str] = []
        for record in self._records.values():
            for label in record.data_labels:
                if label not in labels:
                    labels.append(label)
        return labels

    def build_metadata(self) -> ProvenanceMetadata:
        """Build canonical ProvenanceMetadata for ActionEnvelope."""
        records = list(self._records.values())
        return ProvenanceMetadata(
            trust_boundary_enforced=True,
            sources=records,
            triggering_source=self.triggering_source,
            untrusted_content_present=any(
                r.trust_level == TrustLevel.UNTRUSTED for r in records
            ),
        )
