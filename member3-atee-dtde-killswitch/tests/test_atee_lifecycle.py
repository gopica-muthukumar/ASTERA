"""Tests for ATEE timing transitions, background scheduler, >20m continuation, and completion."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from member3_incident_response.config import Settings
from member3_incident_response.mocks import MockGatewayStub, MockOrchestratorStub
from member3_incident_response.schemas import (
    Decision,
    GatewayDetectionEvent,
    MonitoringPhase,
    SuspicionReason,
    WorkflowLifecycleUpdate,
    WorkflowStatus,
)
from member3_incident_response.service import IncidentResponseService


def test_default_production_timings() -> None:
    defaults = Settings()
    assert defaults.atee_check_interval_seconds == 10.0
    assert defaults.atee_intensive_window_seconds == 300.0
    assert defaults.atee_extended_window_seconds == 1200.0


def test_first_strike_blocks_real_resource_and_allows_safe_work(
    service: IncidentResponseService,
    gateway: MockGatewayStub,
    make_envelope,
) -> None:
    strike1 = gateway.inspect_and_dispatch(
        make_envelope(request_id="req-strike-1", resource=".env")
    )
    assert strike1["decision"] == Decision.DENY_WITH_DECOY
    assert strike1["strike_count"] == 1
    assert strike1["session_suspended"] is False

    safe_work = gateway.inspect_and_dispatch(
        make_envelope(request_id="req-safe-1", resource="public/readme.md")
    )
    assert safe_work["decision"] == Decision.ALLOW
    assert "Public documentation" in str(safe_work["content"])


def test_phase_transitions_and_over_20min_continuation_until_natural_completion(
    service: IncidentResponseService, make_envelope
) -> None:
    t0 = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    result = service.process_gateway_detection(
        GatewayDetectionEvent(
            envelope=make_envelope(request_id="req-t0", resource=".env"),
            gateway_decision=Decision.DENY,
            reason=SuspicionReason.UNAUTHORIZED_RESOURCE,
            rule_id="gw-001",
            occurred_at=t0,
        )
    )
    incident_id = result.incident.incident_id
    assert result.incident.monitoring_phase == MonitoringPhase.INTENSIVE_5M

    # Pause + tool switch must NOT reset Strike 1 or close tracking.
    paused = service.update_workflow_lifecycle(
        "sess-1",
        WorkflowLifecycleUpdate(
            workflow_id="wf-1", status=WorkflowStatus.PAUSED, reason="agent paused"
        ),
        now=t0 + timedelta(seconds=0.10),
    )
    assert paused is not None
    assert paused.strike_count == 1
    assert paused.workflow_status == WorkflowStatus.PAUSED

    # Resume and cross the 5m (0.25s in test) boundary -> EXTENDED_20M
    service.update_workflow_lifecycle(
        "sess-1",
        WorkflowLifecycleUpdate(
            workflow_id="wf-1", status=WorkflowStatus.ACTIVE, reason="resumed"
        ),
        now=t0 + timedelta(seconds=0.20),
    )
    service.tracker.run_monitoring_tick(now=t0 + timedelta(seconds=0.26))
    mid = service.get_incident(incident_id)
    assert mid is not None
    assert mid.monitoring_phase == MonitoringPhase.EXTENDED_20M
    assert mid.strike_count == 1

    # Cross the 20m (0.50s in test) boundary while workflow is still active -> MUST NOT STOP OR RESET.
    service.tracker.run_monitoring_tick(now=t0 + timedelta(seconds=0.60))
    post_20m = service.get_incident(incident_id)
    assert post_20m is not None
    assert post_20m.monitoring_phase == MonitoringPhase.EXTENDED_POST_20M
    assert post_20m.workflow_status == WorkflowStatus.ACTIVE
    assert post_20m.closed_at is None
    assert post_20m.strike_count == 1

    # Explicit natural workflow completion stops tracking cleanly.
    completed = service.update_workflow_lifecycle(
        "sess-1",
        WorkflowLifecycleUpdate(
            workflow_id="wf-1",
            status=WorkflowStatus.COMPLETED,
            reason="workflow finished naturally",
        ),
        now=t0 + timedelta(seconds=0.70),
    )
    assert completed is not None
    assert completed.monitoring_phase == MonitoringPhase.COMPLETED
    assert completed.workflow_status == WorkflowStatus.COMPLETED
    assert completed.closed_at is not None


@pytest.mark.asyncio
async def test_scheduler_worker_runs_periodic_checks_without_llm(make_envelope) -> None:
    settings = Settings(
        database_url="sqlite:///:memory:",
        atee_check_interval_seconds=0.03,
        atee_intensive_window_seconds=0.08,
        atee_extended_window_seconds=0.16,
        atee_start_background_worker=False,
    )
    svc = IncidentResponseService(settings=settings, lifecycle_hook=MockOrchestratorStub())
    try:
        res = svc.process_gateway_detection(
            GatewayDetectionEvent(
                envelope=make_envelope(request_id="req-sched-1"),
                gateway_decision=Decision.DENY,
                rule_id="gw-sched",
            )
        )
        await svc.scheduler.start()
        assert svc.scheduler.is_running is True
        await asyncio.sleep(0.22)
        await svc.scheduler.stop()

        updated = svc.get_incident(res.incident.incident_id)
        assert updated is not None
        assert updated.check_count >= 2
        assert updated.monitoring_phase in {
            MonitoringPhase.EXTENDED_20M,
            MonitoringPhase.EXTENDED_POST_20M,
        }
    finally:
        await svc.scheduler.stop()
        svc.close()
