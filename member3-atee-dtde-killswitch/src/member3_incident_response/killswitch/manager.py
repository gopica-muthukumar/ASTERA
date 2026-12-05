"""External kill-switch enforcement and Member 2 lifecycle hook protocol."""

from __future__ import annotations

import uuid
from typing import Protocol

from member3_incident_response.redaction import redact_value, utc_now
from member3_incident_response.schemas import (
    ActionEnvelope,
    Decision,
    IncidentEventLog,
    SessionActionCheckResponse,
    SessionExecutionState,
)
from member3_incident_response.storage import IncidentRepository


class SessionLifecycleHook(Protocol):
    """Interface implemented by Member 2's agent/session orchestrator."""

    def stop_scheduling(self, session_id: str) -> None:
        """Prevent the orchestrator from scheduling any further agent steps."""

    def reject_queued_actions(self, session_id: str) -> int:
        """Reject any queued tool actions for the session; return count rejected."""

    def revoke_capabilities(self, session_id: str) -> list[str]:
        """Revoke session-scoped capabilities; return list of revoked capability IDs."""

    def cancel_inflight(self, session_id: str) -> bool:
        """Safely cancel in-flight tasks for the session; return True if cancelled."""

    def restore_clean_context(
        self,
        session_id: str,
        clean_context_id: str,
        allowed_tools: list[str],
        max_scope: str,
    ) -> None:
        """Initialize a clean, least-privilege execution context after human review."""


class KillSwitchManager:
    """Enforces session suspension and action rejection completely outside the LLM."""

    def __init__(
        self,
        repository: IncidentRepository,
        lifecycle_hook: SessionLifecycleHook | None = None,
    ) -> None:
        self._repo = repository
        self._hook = lifecycle_hook

    def set_lifecycle_hook(self, hook: SessionLifecycleHook) -> None:
        """Attach or replace the Member 2 orchestrator lifecycle adapter."""
        self._hook = hook

    def suspend_session(
        self,
        *,
        session_id: str,
        workflow_id: str,
        incident_id: str | None,
        reason: str,
        requested_by: str = "atee-engine",
    ) -> SessionExecutionState:
        """Trigger immediate out-of-model suspension for a session."""
        now = utc_now()
        existing = self._repo.get_session_state(session_id)
        rejected_queued = 0
        revoked_caps: list[str] = list(existing.revoked_capabilities) if existing else []
        in_flight_cancelled = False

        if self._hook is not None:
            self._hook.stop_scheduling(session_id)
            rejected_queued = self._hook.reject_queued_actions(session_id)
            newly_revoked = self._hook.revoke_capabilities(session_id)
            for cap in newly_revoked:
                if cap not in revoked_caps:
                    revoked_caps.append(cap)
            in_flight_cancelled = self._hook.cancel_inflight(session_id)

        prior_rejected = existing.rejected_action_count if existing else 0
        safe_reason = redact_value(reason)
        state = SessionExecutionState(
            session_id=session_id,
            workflow_id=workflow_id,
            suspended=True,
            scheduling_enabled=False,
            revoked_capabilities=revoked_caps or ["session:*"],
            allowed_tools=[],
            max_scope=None,
            rejected_action_count=prior_rejected + rejected_queued,
            in_flight_cancelled=in_flight_cancelled,
            suspended_at=now,
            recovered_at=existing.recovered_at if existing else None,
            recovery_reviewer=existing.recovery_reviewer if existing else None,
            suspension_reason=str(safe_reason),
        )
        self._repo.upsert_session_state(state)

        if incident_id:
            self._repo.append_event(
                IncidentEventLog(
                    event_id=f"evt-{uuid.uuid4().hex[:12]}",
                    incident_id=incident_id,
                    workflow_id=workflow_id,
                    session_id=session_id,
                    event_type="KILL_SWITCH_TRIGGERED",
                    decision=Decision.DENY,
                    summary={
                        "requested_by": requested_by,
                        "reason": safe_reason,
                        "scheduling_enabled": False,
                        "rejected_queued_actions": rejected_queued,
                        "revoked_capabilities": state.revoked_capabilities,
                        "in_flight_cancelled": in_flight_cancelled,
                    },
                    created_at=now,
                )
            )

        return state

    def check_action_allowed(
        self, envelope: ActionEnvelope
    ) -> SessionActionCheckResponse:
        """Verify outside the model whether a session may execute a tool action."""
        state = self._repo.get_session_state(envelope.session_id)
        if state is None:
            return SessionActionCheckResponse(
                session_id=envelope.session_id,
                allowed_to_proceed=True,
                decision=Decision.ALLOW,
                suspended=False,
                reason="Session is active with no kill-switch hold.",
            )

        if state.suspended or not state.scheduling_enabled:
            updated = state.model_copy(
                update={"rejected_action_count": state.rejected_action_count + 1}
            )
            self._repo.upsert_session_state(updated)
            active_inc = self._repo.get_active_incident_for_session(
                envelope.workflow_id, envelope.session_id
            )
            if active_inc is not None:
                self._repo.append_event(
                    IncidentEventLog(
                        event_id=f"evt-{uuid.uuid4().hex[:12]}",
                        incident_id=active_inc.incident_id,
                        workflow_id=envelope.workflow_id,
                        session_id=envelope.session_id,
                        event_type="SUSPENDED_ACTION_REJECTED",
                        decision=Decision.DENY,
                        summary=redact_value(
                            {
                                "request_id": envelope.request_id,
                                "tool": envelope.tool,
                                "operation": envelope.operation,
                                "resource": envelope.resource,
                            }
                        ),
                        created_at=utc_now(),
                    )
                )
            return SessionActionCheckResponse(
                session_id=envelope.session_id,
                allowed_to_proceed=False,
                decision=Decision.DENY,
                suspended=True,
                reason="Session is suspended by kill switch; action rejected.",
            )

        # Post-recovery least-privilege enforcement: allow only approved tools.
        if state.allowed_tools and envelope.tool not in state.allowed_tools:
            updated = state.model_copy(
                update={"rejected_action_count": state.rejected_action_count + 1}
            )
            self._repo.upsert_session_state(updated)
            return SessionActionCheckResponse(
                session_id=envelope.session_id,
                allowed_to_proceed=False,
                decision=Decision.DENY,
                suspended=False,
                reason=(
                    f"Tool '{envelope.tool}' is not permitted under least-privilege "
                    f"recovery scopes {state.allowed_tools}."
                ),
            )

        return SessionActionCheckResponse(
            session_id=envelope.session_id,
            allowed_to_proceed=True,
            decision=Decision.ALLOW,
            suspended=False,
            reason="Session permitted under current execution state.",
        )

    def get_session_state(self, session_id: str) -> SessionExecutionState | None:
        return self._repo.get_session_state(session_id)
