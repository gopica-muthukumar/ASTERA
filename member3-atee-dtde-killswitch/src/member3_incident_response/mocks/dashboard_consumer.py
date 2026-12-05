"""STUB FOR MEMBER 4: Replace with real Member 4 Dashboard & Reporting integration."""

from __future__ import annotations

from typing import Any

from member3_incident_response.service import IncidentResponseService


class MockDashboardConsumer:
    """Reads redacted incident state and audit trail for dashboard rendering."""

    def __init__(self, service: IncidentResponseService) -> None:
        self._service = service

    def build_incident_summary(self, incident_id: str) -> dict[str, Any] | None:
        incident = self._service.get_incident(incident_id)
        if incident is None:
            return None
        events = self._service.list_incident_events(incident_id)
        session = self._service.get_session_state(incident.session_id)
        return {
            "incident_id": incident.incident_id,
            "workflow_id": incident.workflow_id,
            "session_id": incident.session_id,
            "strike_count": incident.strike_count,
            "monitoring_phase": incident.monitoring_phase.value,
            "workflow_status": incident.workflow_status.value,
            "evidence_count": len(incident.evidence_refs),
            "event_types": [evt.event_type for evt in events],
            "session_suspended": session.suspended if session else False,
        }
