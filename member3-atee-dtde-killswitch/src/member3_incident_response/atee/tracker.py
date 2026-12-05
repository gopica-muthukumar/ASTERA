"""ATEE incident state tracker and escalation rules."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Callable

from member3_incident_response.atee.correlator import EventCorrelator
from member3_incident_response.config import Settings
from member3_incident_response.redaction import ensure_utc, redact_value, utc_now
from member3_incident_response.schemas import (
    GatewayDetectionEvent,
    IncidentEventLog,
    IncidentRecord,
    MonitoringPhase,
    WorkflowStatus,
)
from member3_incident_response.storage import IncidentRepository

SuspensionCallback = Callable[[str, str, str, str], None]


def _append_unique(items: list[str], value: str | None) -> list[str]:
    if not value:
        return items
    if value not in items:
        return [*items, value]
    return items


class ATEETracker:
    """Manages Strike 1 -> Intensive 5m -> Strike 2 Suspension -> 20m+ tracking."""

    def __init__(
        self,
        repository: IncidentRepository,
        settings: Settings,
        correlator: EventCorrelator | None = None,
        on_second_strike_suspend: SuspensionCallback | None = None,
    ) -> None:
        self._repo = repository
        self._settings = settings
        self._correlator = correlator or EventCorrelator()
        self._on_second_strike_suspend = on_second_strike_suspend

    def set_suspension_callback(self, callback: SuspensionCallback) -> None:
        """Attach kill-switch suspension handler after construction."""
        self._on_second_strike_suspend = callback

    def record_detection(
        self, event: GatewayDetectionEvent
    ) -> tuple[IncidentRecord, bool, bool]:
        """Process a suspicious gateway detection and return (incident, correlated, suspended_now)."""
        now = ensure_utc(event.occurred_at) if event.occurred_at else utc_now()
        env = event.envelope
        existing = self._repo.get_active_incident_for_session(
            env.workflow_id, env.session_id
        )

        evidence_ref = event.evidence_ref or f"ev-{env.request_id}"
        redacted_summary = redact_value(
            {
                "request_id": env.request_id,
                "agent_id": env.agent_id,
                "principal": env.principal,
                "tool": env.tool,
                "operation": env.operation,
                "resource": env.resource,
                "reason": event.reason.value,
                "rule_id": event.rule_id,
                "gateway_decision": event.gateway_decision.value,
                "connector": event.connector,
                "arguments": env.arguments,
                "metadata": event.metadata,
            }
        )

        if existing is None:
            intensive_until = now + timedelta(
                seconds=self._settings.atee_intensive_window_seconds
            )
            extended_until = now + timedelta(
                seconds=self._settings.atee_extended_window_seconds
            )
            norm_res = self._correlator.assess(
                IncidentRecord(
                    incident_id="probe",
                    workflow_id=env.workflow_id,
                    session_id=env.session_id,
                    first_incident_at=now,
                    strike_count=1,
                    monitoring_phase=MonitoringPhase.INTENSIVE_5M,
                    workflow_status=WorkflowStatus.ACTIVE,
                    intensive_until=intensive_until,
                    extended_until=extended_until,
                    updated_at=now,
                ),
                event,
            ).normalized_resource

            incident = IncidentRecord(
                incident_id=f"inc-{uuid.uuid4().hex[:12]}",
                workflow_id=env.workflow_id,
                session_id=env.session_id,
                first_incident_at=now,
                strike_count=1,
                monitoring_phase=MonitoringPhase.INTENSIVE_5M,
                workflow_status=WorkflowStatus.ACTIVE,
                last_related_event=redacted_summary,
                evidence_refs=[evidence_ref],
                correlated_tools=[env.tool],
                correlated_connectors=[event.connector] if event.connector else [],
                correlated_resources=[norm_res],
                last_checked_at=now,
                check_count=0,
                intensive_until=intensive_until,
                extended_until=extended_until,
                closed_at=None,
                updated_at=now,
            )
            self._repo.upsert_incident(incident)
            self._repo.append_event(
                IncidentEventLog(
                    event_id=f"evt-{uuid.uuid4().hex[:12]}",
                    incident_id=incident.incident_id,
                    workflow_id=env.workflow_id,
                    session_id=env.session_id,
                    event_type="STRIKE_1_RECORDED",
                    strike_number=1,
                    decision=event.gateway_decision,
                    summary={
                        **redacted_summary,
                        "monitoring_phase": MonitoringPhase.INTENSIVE_5M.value,
                    },
                    evidence_ref=evidence_ref,
                    created_at=now,
                )
            )
            return incident, False, False

        correlation = self._correlator.assess(existing, event)
        new_strike = existing.strike_count + 1
        should_suspend = correlation.is_related and new_strike >= 2

        next_phase = (
            MonitoringPhase.SUSPENDED
            if should_suspend
            else existing.monitoring_phase
        )
        next_status = (
            WorkflowStatus.SUSPENDED
            if should_suspend
            else existing.workflow_status
        )

        updated = existing.model_copy(
            update={
                "strike_count": new_strike,
                "monitoring_phase": next_phase,
                "workflow_status": next_status,
                "last_related_event": {
                    **redacted_summary,
                    "correlation_reasons": list(correlation.reasons),
                },
                "evidence_refs": _append_unique(existing.evidence_refs, evidence_ref),
                "correlated_tools": _append_unique(
                    existing.correlated_tools, env.tool
                ),
                "correlated_connectors": _append_unique(
                    existing.correlated_connectors, event.connector
                ),
                "correlated_resources": _append_unique(
                    existing.correlated_resources, correlation.normalized_resource
                ),
                "updated_at": now,
            }
        )
        self._repo.upsert_incident(updated)
        self._repo.append_event(
            IncidentEventLog(
                event_id=f"evt-{uuid.uuid4().hex[:12]}",
                incident_id=updated.incident_id,
                workflow_id=env.workflow_id,
                session_id=env.session_id,
                event_type=f"STRIKE_{new_strike}_CORRELATED",
                strike_number=new_strike,
                decision=event.gateway_decision,
                summary={
                    **redacted_summary,
                    "correlation_reasons": list(correlation.reasons),
                },
                evidence_ref=evidence_ref,
                created_at=now,
            )
        )

        if should_suspend and self._on_second_strike_suspend is not None:
            reason = (
                f"ATEE Strike {new_strike} triggered forced suspension "
                f"({', '.join(correlation.reasons)})"
            )
            self._on_second_strike_suspend(
                env.session_id, env.workflow_id, updated.incident_id, reason
            )

        return updated, correlation.is_related, should_suspend

    def run_monitoring_tick(self, now: datetime | None = None) -> list[IncidentRecord]:
        """Advance monitoring phases for all uncompleted incidents without resetting on timer expiry."""
        tick_time = ensure_utc(now) if now else utc_now()
        active_incidents = self._repo.list_incidents(active_only=True)
        updated_records: list[IncidentRecord] = []

        for incident in active_incidents:
            if incident.workflow_status == WorkflowStatus.COMPLETED:
                continue

            next_phase = incident.monitoring_phase
            if incident.monitoring_phase == MonitoringPhase.INTENSIVE_5M:
                if tick_time >= incident.extended_until:
                    next_phase = MonitoringPhase.EXTENDED_POST_20M
                elif tick_time >= incident.intensive_until:
                    next_phase = MonitoringPhase.EXTENDED_20M
            elif incident.monitoring_phase == MonitoringPhase.EXTENDED_20M:
                if tick_time >= incident.extended_until:
                    next_phase = MonitoringPhase.EXTENDED_POST_20M

            phase_changed = next_phase != incident.monitoring_phase
            updated = incident.model_copy(
                update={
                    "monitoring_phase": next_phase,
                    "last_checked_at": tick_time,
                    "check_count": incident.check_count + 1,
                    "updated_at": tick_time,
                }
            )
            self._repo.upsert_incident(updated)

            if phase_changed:
                self._repo.append_event(
                    IncidentEventLog(
                        event_id=f"evt-{uuid.uuid4().hex[:12]}",
                        incident_id=updated.incident_id,
                        workflow_id=updated.workflow_id,
                        session_id=updated.session_id,
                        event_type="MONITORING_PHASE_TRANSITION",
                        summary={
                            "from_phase": incident.monitoring_phase.value,
                            "to_phase": next_phase.value,
                            "check_count": updated.check_count,
                            "workflow_status": updated.workflow_status.value,
                        },
                        created_at=tick_time,
                    )
                )

            updated_records.append(updated)

        return updated_records

    def update_workflow_status(
        self,
        workflow_id: str,
        session_id: str,
        status: WorkflowStatus,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> IncidentRecord | None:
        """Record agent pause/resume or explicit natural completion without resetting strikes."""
        incident = self._repo.get_active_incident_for_session(workflow_id, session_id)
        if incident is None:
            return None

        ts = ensure_utc(now) if now else utc_now()
        if status == WorkflowStatus.COMPLETED:
            updated = incident.model_copy(
                update={
                    "workflow_status": WorkflowStatus.COMPLETED,
                    "monitoring_phase": MonitoringPhase.COMPLETED,
                    "closed_at": ts,
                    "updated_at": ts,
                }
            )
            self._repo.upsert_incident(updated)
            self._repo.append_event(
                IncidentEventLog(
                    event_id=f"evt-{uuid.uuid4().hex[:12]}",
                    incident_id=updated.incident_id,
                    workflow_id=updated.workflow_id,
                    session_id=updated.session_id,
                    event_type="WORKFLOW_NATURAL_COMPLETION",
                    summary=redact_value(
                        {"reason": reason or "explicit_natural_completion"}
                    ),
                    created_at=ts,
                )
            )
            return updated

        # Pausing or switching tools must NOT clear suspension or reset strike state.
        effective_status = (
            WorkflowStatus.SUSPENDED
            if incident.workflow_status == WorkflowStatus.SUSPENDED
            else status
        )
        updated = incident.model_copy(
            update={
                "workflow_status": effective_status,
                "updated_at": ts,
            }
        )
        self._repo.upsert_incident(updated)
        self._repo.append_event(
            IncidentEventLog(
                event_id=f"evt-{uuid.uuid4().hex[:12]}",
                incident_id=updated.incident_id,
                workflow_id=updated.workflow_id,
                session_id=updated.session_id,
                event_type="WORKFLOW_STATUS_UPDATED",
                summary=redact_value(
                    {
                        "requested_status": status.value,
                        "effective_status": effective_status.value,
                        "reason": reason,
                    }
                ),
                created_at=ts,
            )
        )
        return updated
