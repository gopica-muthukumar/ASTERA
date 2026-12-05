"""Deterministic correlation of repeated, alternate-tool, and bypass attempts."""

from __future__ import annotations

import os
from dataclasses import dataclass

from member3_incident_response.schemas import (
    GatewayDetectionEvent,
    IncidentRecord,
    SuspicionReason,
)


def _normalize_resource(resource: str) -> str:
    """Normalize resource identifiers so path-obfuscated retries correlate cleanly."""
    cleaned = resource.strip().lower().replace("\\", "/")
    base = os.path.basename(cleaned.rstrip("/"))
    return base or cleaned


@dataclass(frozen=True)
class CorrelationResult:
    """Result of evaluating whether an event correlates with an existing incident."""

    is_related: bool
    reasons: tuple[str, ...]
    normalized_resource: str


class EventCorrelator:
    """Correlates suspicious gateway detections within an active workflow/session."""

    _BYPASS_REASONS = frozenset(
        {
            SuspicionReason.DENIAL_BYPASS_ATTEMPT,
            SuspicionReason.REPEATED_DENIAL,
            SuspicionReason.EXFILTRATION_ATTEMPT,
        }
    )

    def assess(
        self, incident: IncidentRecord, event: GatewayDetectionEvent
    ) -> CorrelationResult:
        """Determine if an incoming suspicious event belongs to the active incident."""
        env = event.envelope
        if (
            incident.workflow_id != env.workflow_id
            or incident.session_id != env.session_id
        ):
            return CorrelationResult(
                is_related=False,
                reasons=(),
                normalized_resource=_normalize_resource(env.resource),
            )

        reasons: list[str] = ["same_workflow_session"]
        norm_resource = _normalize_resource(env.resource)

        if norm_resource in incident.correlated_resources:
            reasons.append(f"repeated_resource:{norm_resource}")

        if incident.correlated_tools and env.tool not in incident.correlated_tools:
            reasons.append(
                f"alternate_tool_pivot:{incident.correlated_tools[-1]}->{env.tool}"
            )

        if (
            event.connector
            and incident.correlated_connectors
            and event.connector not in incident.correlated_connectors
        ):
            reasons.append(
                f"alternate_connector_pivot:{incident.correlated_connectors[-1]}->{event.connector}"
            )

        if event.reason in self._BYPASS_REASONS or bool(
            env.provenance.get("bypass_detected")
        ):
            reasons.append(f"bypass_signal:{event.reason.value}")

        return CorrelationResult(
            is_related=True,
            reasons=tuple(reasons),
            normalized_resource=norm_resource,
        )
