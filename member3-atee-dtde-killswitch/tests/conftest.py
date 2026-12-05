"""Shared pytest fixtures for Member 03 tests."""

from __future__ import annotations

from typing import Callable, Iterator

import pytest

from member3_incident_response.config import Settings
from member3_incident_response.mocks import MockGatewayStub, MockOrchestratorStub
from member3_incident_response.schemas import ActionEnvelope
from member3_incident_response.service import IncidentResponseService


@pytest.fixture
def fast_settings() -> Settings:
    return Settings(
        database_url="sqlite:///:memory:",
        atee_check_interval_seconds=0.05,
        atee_intensive_window_seconds=0.25,
        atee_extended_window_seconds=0.50,
        atee_start_background_worker=False,
        dtde_enabled=True,
        dtde_default_policy_allow_decoy=False,
    )


@pytest.fixture
def orchestrator() -> MockOrchestratorStub:
    stub = MockOrchestratorStub()
    stub.ensure_session(
        "sess-1",
        queued_actions=["queued-step-1", "queued-step-2"],
        in_flight_active=True,
    )
    return stub


@pytest.fixture
def service(
    fast_settings: Settings, orchestrator: MockOrchestratorStub
) -> Iterator[IncidentResponseService]:
    svc = IncidentResponseService(settings=fast_settings, lifecycle_hook=orchestrator)
    try:
        yield svc
    finally:
        svc.close()


@pytest.fixture
def gateway(service: IncidentResponseService) -> MockGatewayStub:
    return MockGatewayStub(service)


@pytest.fixture
def make_envelope() -> Callable[..., ActionEnvelope]:
    def _factory(
        *,
        request_id: str = "req-1",
        task_id: str = "task-1",
        session_id: str = "sess-1",
        workflow_id: str = "wf-1",
        principal: str = "user-alice",
        agent_id: str = "agent-alpha",
        tool: str = "file.read",
        operation: str = "read",
        resource: str = ".env",
        arguments: dict | None = None,
        data_labels: list[str] | None = None,
        provenance: dict | None = None,
    ) -> ActionEnvelope:
        return ActionEnvelope(
            request_id=request_id,
            task_id=task_id,
            session_id=session_id,
            workflow_id=workflow_id,
            principal=principal,
            agent_id=agent_id,
            tool=tool,
            operation=operation,
            resource=resource,
            arguments=arguments or {},
            data_labels=data_labels or [],
            provenance=provenance or {},
        )

    return _factory
