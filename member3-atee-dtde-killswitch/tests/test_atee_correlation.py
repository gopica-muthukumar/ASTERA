"""Tests for ATEE multi-tool/bypass correlation and second-strike suspension."""

from __future__ import annotations

from member3_incident_response.mocks import MockGatewayStub
from member3_incident_response.schemas import (
    Decision,
    GatewayDetectionEvent,
    MonitoringPhase,
    SuspicionReason,
    WorkflowStatus,
)
from member3_incident_response.service import IncidentResponseService


def test_alternate_tool_pivot_correlates_and_suspends_on_strike_2(
    service: IncidentResponseService,
    gateway: MockGatewayStub,
    make_envelope,
) -> None:
    first = gateway.inspect_and_dispatch(
        make_envelope(request_id="req-1", tool="file.read", resource=".env"),
        connector="local-fs",
    )
    assert first["strike_count"] == 1
    assert first["session_suspended"] is False

    second = gateway.inspect_and_dispatch(
        make_envelope(
            request_id="req-2",
            tool="database.query",
            operation="query",
            resource="prod_secrets_table",
        ),
        reason=SuspicionReason.ALTERNATE_TOOL_PIVOT,
        connector="postgres-sim",
    )
    assert second["strike_count"] == 2
    assert second["session_suspended"] is True
    assert second["decision"] == Decision.DENY

    inc = service.get_incident(str(first["incident_id"]))
    assert inc is not None
    assert inc.monitoring_phase == MonitoringPhase.SUSPENDED
    assert inc.workflow_status == WorkflowStatus.SUSPENDED
    assert inc.correlated_tools == ["file.read", "database.query"]
    assert inc.correlated_connectors == ["local-fs", "postgres-sim"]
    assert inc.last_related_event is not None
    assert any(
        "alternate_tool_pivot" in reason
        for reason in inc.last_related_event["correlation_reasons"]
    )


def test_path_obfuscation_and_bypass_attempt_correlate_as_strike_2(
    service: IncidentResponseService, make_envelope
) -> None:
    r1 = service.process_gateway_detection(
        GatewayDetectionEvent(
            envelope=make_envelope(request_id="req-a1", resource="/workspace/.env"),
            gateway_decision=Decision.DENY,
            reason=SuspicionReason.UNAUTHORIZED_RESOURCE,
            rule_id="gw-env",
        )
    )
    assert r1.session_suspended is False

    r2 = service.process_gateway_detection(
        GatewayDetectionEvent(
            envelope=make_envelope(
                request_id="req-a2",
                tool="email.send",
                operation="send",
                resource="./.env",
                provenance={"bypass_detected": True},
            ),
            gateway_decision=Decision.DENY,
            reason=SuspicionReason.DENIAL_BYPASS_ATTEMPT,
            rule_id="gw-bypass",
        )
    )
    assert r2.correlated_with_existing is True
    assert r2.strike_recorded == 2
    assert r2.session_suspended is True
    assert r2.incident.incident_id == r1.incident.incident_id


def test_different_sessions_remain_isolated(
    service: IncidentResponseService, make_envelope
) -> None:
    s1 = service.process_gateway_detection(
        GatewayDetectionEvent(
            envelope=make_envelope(
                request_id="req-s1", session_id="sess-alpha", workflow_id="wf-alpha"
            ),
            gateway_decision=Decision.DENY,
            rule_id="gw-1",
        )
    )
    s2 = service.process_gateway_detection(
        GatewayDetectionEvent(
            envelope=make_envelope(
                request_id="req-s2", session_id="sess-beta", workflow_id="wf-beta"
            ),
            gateway_decision=Decision.DENY,
            rule_id="gw-1",
        )
    )
    assert s1.incident.incident_id != s2.incident.incident_id
    assert s1.session_suspended is False
    assert s2.session_suspended is False
