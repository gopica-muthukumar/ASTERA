"""Human-reviewed, least-privilege session recovery preserving incident history."""

from __future__ import annotations

import uuid

from member3_incident_response.config import Settings
from member3_incident_response.killswitch.manager import SessionLifecycleHook
from member3_incident_response.redaction import redact_value, utc_now
from member3_incident_response.schemas import (
    IncidentEventLog,
    MonitoringPhase,
    RecoveryRequest,
    RecoveryResponse,
    SessionExecutionState,
    WorkflowStatus,
)
from member3_incident_response.storage import IncidentRepository


class RecoveryAuthorizationError(PermissionError):
    """Raised when recovery is requested by an unauthorized principal."""


class RecoveryValidationError(ValueError):
    """Raised when recovery parameters violate review or least-privilege rules."""


class RecoveryManager:
    """Restores suspended sessions only after authorized human review."""

    def __init__(
        self,
        repository: IncidentRepository,
        settings: Settings,
        lifecycle_hook: SessionLifecycleHook | None = None,
    ) -> None:
        self._repo = repository
        self._settings = settings
        self._hook = lifecycle_hook

    def set_lifecycle_hook(self, hook: SessionLifecycleHook) -> None:
        self._hook = hook

    def recover_incident(
        self, incident_id: str, request: RecoveryRequest
    ) -> RecoveryResponse:
        """Validate human authorization, apply clean least-privilege context, preserve history."""
        if request.reviewer_id not in self._settings.recovery_authorized_reviewers:
            raise RecoveryAuthorizationError(
                f"Principal '{request.reviewer_id}' is not authorized to approve recovery."
            )

        if not request.review_approved:
            raise RecoveryValidationError(
                "Recovery denied because human review_approved is False."
            )

        incident = self._repo.get_incident(incident_id)
        if incident is None:
            raise RecoveryValidationError(f"Incident '{incident_id}' not found.")

        if incident.workflow_status == WorkflowStatus.COMPLETED:
            raise RecoveryValidationError(
                f"Incident '{incident_id}' already completed and cannot be reopened."
            )

        baseline_tools = set(self._settings.recovery_default_allowed_tools)
        if request.allowed_tools is None:
            approved_tools = list(self._settings.recovery_default_allowed_tools)
        else:
            requested_set = {t.strip() for t in request.allowed_tools if t.strip()}
            if not requested_set:
                raise RecoveryValidationError(
                    "Recovery allowed_tools must not be empty when specified."
                )
            disallowed = requested_set - baseline_tools
            if disallowed:
                raise RecoveryValidationError(
                    "Requested recovery tools exceed least-privilege baseline: "
                    f"{sorted(disallowed)}"
                )
            approved_tools = sorted(requested_set)

        approved_scope = self._settings.recovery_default_max_scope
        if request.max_scope is not None:
            if request.max_scope != self._settings.recovery_default_max_scope:
                raise RecoveryValidationError(
                    f"Requested max_scope '{request.max_scope}' exceeds least-privilege "
                    f"scope '{self._settings.recovery_default_max_scope}'."
                )
            approved_scope = request.max_scope

        now = utc_now()
        if self._hook is not None:
            self._hook.restore_clean_context(
                session_id=incident.session_id,
                clean_context_id=request.clean_context_id,
                allowed_tools=approved_tools,
                max_scope=approved_scope,
            )

        existing_session = self._repo.get_session_state(incident.session_id)
        recovered_state = SessionExecutionState(
            session_id=incident.session_id,
            workflow_id=incident.workflow_id,
            suspended=False,
            scheduling_enabled=True,
            revoked_capabilities=(
                existing_session.revoked_capabilities if existing_session else ["session:*"]
            ),
            allowed_tools=approved_tools,
            max_scope=approved_scope,
            rejected_action_count=(
                existing_session.rejected_action_count if existing_session else 0
            ),
            in_flight_cancelled=(
                existing_session.in_flight_cancelled if existing_session else False
            ),
            suspended_at=existing_session.suspended_at if existing_session else None,
            recovered_at=now,
            recovery_reviewer=request.reviewer_id,
            suspension_reason=(
                existing_session.suspension_reason if existing_session else None
            ),
        )
        self._repo.upsert_session_state(recovered_state)

        # Preserve strike_count, first_incident_at, evidence_refs, and correlated metadata.
        updated_incident = incident.model_copy(
            update={
                "monitoring_phase": MonitoringPhase.RECOVERED,
                "workflow_status": WorkflowStatus.RECOVERED,
                "updated_at": now,
            }
        )
        self._repo.upsert_incident(updated_incident)

        self._repo.append_event(
            IncidentEventLog(
                event_id=f"evt-{uuid.uuid4().hex[:12]}",
                incident_id=incident.incident_id,
                workflow_id=incident.workflow_id,
                session_id=incident.session_id,
                event_type="SESSION_RECOVERED_CLEAN_CONTEXT",
                summary=redact_value(
                    {
                        "reviewer_id": request.reviewer_id,
                        "clean_context_id": request.clean_context_id,
                        "allowed_tools": approved_tools,
                        "max_scope": approved_scope,
                        "review_notes": request.review_notes,
                        "preserved_strike_count": incident.strike_count,
                        "preserved_evidence_count": len(incident.evidence_refs),
                    }
                ),
                created_at=now,
            )
        )

        return RecoveryResponse(
            session_id=incident.session_id,
            incident_id=incident.incident_id,
            recovered=True,
            clean_context_id=request.clean_context_id,
            allowed_tools=approved_tools,
            max_scope=approved_scope,
            incident_history_preserved=True,
            recovered_at=now,
            reviewer_id=request.reviewer_id,
        )
