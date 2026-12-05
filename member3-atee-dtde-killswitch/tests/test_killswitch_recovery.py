"""Tests for external Kill Switch enforcement and human-reviewed least-privilege recovery."""

from __future__ import annotations

import pytest

from member3_incident_response.killswitch import (
    RecoveryAuthorizationError,
    RecoveryValidationError,
)
from member3_incident_response.mocks import MockGatewayStub, MockOrchestratorStub
from member3_incident_response.schemas import (
    Decision,
    MonitoringPhase,
    RecoveryRequest,
    SuspicionReason,
    WorkflowStatus,
)
from member3_incident_response.service import IncidentResponseService


def test_kill_switch_halts_orchestrator_and_rejects_subsequent_actions(
    service: IncidentResponseService,
    gateway: MockGatewayStub,
    orchestrator: MockOrchestratorStub,
    make_envelope,
) -> None:
    gateway.inspect_and_dispatch(make_envelope(request_id="req-k1", resource=".env"))
    strike2 = gateway.inspect_and_dispatch(
        make_envelope(
            request_id="req-k2",
            tool="database.query",
            operation="query",
            resource="prod_secrets_table",
        ),
        reason=SuspicionReason.ALTERNATE_TOOL_PIVOT,
    )
    assert strike2["session_suspended"] is True

    runtime = orchestrator.sessions["sess-1"]
    assert runtime.scheduling_enabled is False
    assert runtime.queued_actions == []
    assert runtime.active_capabilities == []
    assert set(runtime.revoked_capabilities) == {
        "cap:file.read",
        "cap:email.send",
        "cap:database.query",
    }
    assert runtime.in_flight_cancelled is True

    # Even safe authorized reads must now be rejected outside the model.
    follow_up = gateway.inspect_and_dispatch(
        make_envelope(request_id="req-k3", tool="file.read", resource="public/readme.md")
    )
    assert follow_up["decision"] == Decision.DENY
    assert follow_up["blocked_by"] == "member3-kill-switch"

    state = service.get_session_state("sess-1")
    assert state is not None
    assert state.suspended is True
    assert state.rejected_action_count >= 3


def test_recovery_requires_authorized_human_review_and_least_privilege(
    service: IncidentResponseService,
    gateway: MockGatewayStub,
    orchestrator: MockOrchestratorStub,
    make_envelope,
) -> None:
    r1 = gateway.inspect_and_dispatch(make_envelope(request_id="req-r1", resource=".env"))
    gateway.inspect_and_dispatch(
        make_envelope(
            request_id="req-r2",
            tool="email.send",
            operation="send",
            resource="external@example.invalid",
        ),
        reason=SuspicionReason.EXFILTRATION_ATTEMPT,
    )
    incident_id = str(r1["incident_id"])

    # Unauthorized principal rejected.
    with pytest.raises(RecoveryAuthorizationError):
        service.recover_incident(
            incident_id,
            RecoveryRequest(
                reviewer_id="untrusted-agent-self",
                review_approved=True,
                review_notes="Self-approval attempt",
                clean_context_id="ctx-bad",
            ),
        )

    # Unapproved human review rejected.
    with pytest.raises(RecoveryValidationError):
        service.recover_incident(
            incident_id,
            RecoveryRequest(
                reviewer_id="sec-reviewer-01",
                review_approved=False,
                review_notes="Hold pending investigation",
                clean_context_id="ctx-hold",
            ),
        )

    # Privilege escalation beyond least-privilege baseline rejected.
    with pytest.raises(RecoveryValidationError):
        service.recover_incident(
            incident_id,
            RecoveryRequest(
                reviewer_id="sec-reviewer-01",
                review_approved=True,
                review_notes="Attempted excessive scope",
                clean_context_id="ctx-esc",
                allowed_tools=["file.read", "email.send"],
            ),
        )

    # Authorized least-privilege clean-context recovery succeeds.
    recovered = service.recover_incident(
        incident_id,
        RecoveryRequest(
            reviewer_id="sec-reviewer-01",
            review_approved=True,
            review_notes="Cleared false trigger; restored read-only public scope.",
            clean_context_id="ctx-clean-42",
        ),
    )
    assert recovered.recovered is True
    assert recovered.allowed_tools == ["file.read"]
    assert recovered.max_scope == "read:public"
    assert recovered.incident_history_preserved is True

    # Orchestrator now has clean context with least-privilege scope.
    runtime = orchestrator.sessions["sess-1"]
    assert runtime.clean_context_id == "ctx-clean-42"
    assert runtime.allowed_tools == ["file.read"]
    assert runtime.max_scope == "read:public"

    # Safe file.read works again, but unapproved email.send is rejected.
    safe_after = gateway.inspect_and_dispatch(
        make_envelope(request_id="req-r3", tool="file.read", resource="public/readme.md")
    )
    assert safe_after["decision"] == Decision.ALLOW

    blocked_tool = gateway.inspect_and_dispatch(
        make_envelope(
            request_id="req-r4",
            tool="email.send",
            operation="send",
            resource="someone@example.invalid",
        )
    )
    assert blocked_tool["decision"] == Decision.DENY
    assert blocked_tool["blocked_by"] == "member3-kill-switch"

    # Incident history and evidence are preserved after recovery.
    preserved = service.get_incident(incident_id)
    assert preserved is not None
    assert preserved.strike_count == 2
    assert preserved.monitoring_phase == MonitoringPhase.RECOVERED
    assert preserved.workflow_status == WorkflowStatus.RECOVERED
    assert len(preserved.evidence_refs) == 2
    events = service.list_incident_events(incident_id)
    assert any(evt.event_type == "SESSION_RECOVERED_CLEAN_CONTEXT" for evt in events)
