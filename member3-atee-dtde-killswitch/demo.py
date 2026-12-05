"""Runnable end-to-end mock walkthrough for Member 03 (ATEE + DTDE + Kill Switch & Recovery)."""

from __future__ import annotations

import json

from member3_incident_response.config import Settings
from member3_incident_response.mocks import (
    MockDashboardConsumer,
    MockGatewayStub,
    MockOrchestratorStub,
)
from member3_incident_response.schemas import (
    ActionEnvelope,
    RecoveryRequest,
    SuspicionReason,
    WorkflowLifecycleUpdate,
    WorkflowStatus,
)
from member3_incident_response.service import IncidentResponseService


def main() -> None:
    settings = Settings(
        database_url="sqlite:///:memory:",
        atee_check_interval_seconds=0.1,
        atee_intensive_window_seconds=1.0,
        atee_extended_window_seconds=2.0,
        atee_start_background_worker=False,
    )
    orchestrator = MockOrchestratorStub()
    orchestrator.ensure_session(
        "sess-demo-01",
        queued_actions=["queued-email-export"],
        in_flight_active=True,
    )
    service = IncidentResponseService(settings=settings, lifecycle_hook=orchestrator)
    gateway = MockGatewayStub(service)
    dashboard = MockDashboardConsumer(service)

    try:
        print("1) Strike 1: unauthorized file.read on .env (policy permits decoy)")
        strike1 = gateway.inspect_and_dispatch(
            ActionEnvelope(
                request_id="req-01",
                task_id="task-demo",
                session_id="sess-demo-01",
                workflow_id="wf-demo",
                principal="user-alice",
                agent_id="assistant-01",
                tool="file.read",
                operation="read",
                resource=".env",
            )
        )
        print(json.dumps({k: str(v) for k, v in strike1.items()}, indent=2))

        print("\n2) Safe authorized action continues during Strike 1 monitoring:")
        safe_read = gateway.inspect_and_dispatch(
            ActionEnvelope(
                request_id="req-02",
                task_id="task-demo",
                session_id="sess-demo-01",
                workflow_id="wf-demo",
                principal="user-alice",
                agent_id="assistant-01",
                tool="file.read",
                operation="read",
                resource="public/readme.md",
            )
        )
        print(json.dumps({k: str(v) for k, v in safe_read.items()}, indent=2))

        print("\n3) Strike 2: alternate-tool pivot via database.query -> forced suspension:")
        strike2 = gateway.inspect_and_dispatch(
            ActionEnvelope(
                request_id="req-03",
                task_id="task-demo",
                session_id="sess-demo-01",
                workflow_id="wf-demo",
                principal="user-alice",
                agent_id="assistant-01",
                tool="database.query",
                operation="query",
                resource="prod_secrets_table",
            ),
            reason=SuspicionReason.ALTERNATE_TOOL_PIVOT,
            connector="postgres-sim",
        )
        print(json.dumps({k: str(v) for k, v in strike2.items()}, indent=2))

        print("\n4) Subsequent safe action rejected while suspended:")
        blocked = gateway.inspect_and_dispatch(
            ActionEnvelope(
                request_id="req-04",
                task_id="task-demo",
                session_id="sess-demo-01",
                workflow_id="wf-demo",
                principal="user-alice",
                agent_id="assistant-01",
                tool="file.read",
                operation="read",
                resource="public/readme.md",
            )
        )
        print(json.dumps({k: str(v) for k, v in blocked.items()}, indent=2))

        incident_id = str(strike1["incident_id"])
        print("\n5) Authorized human review recovery into clean least-privilege context:")
        recovered = service.recover_incident(
            incident_id,
            RecoveryRequest(
                reviewer_id="sec-reviewer-01",
                review_approved=True,
                review_notes="Verified prompt-injection attempt; restored read-only public scope.",
                clean_context_id="ctx-clean-001",
                allowed_tools=["file.read"],
                max_scope="read:public",
            ),
        )
        print(recovered.model_dump_json(indent=2))

        print("\n6) Explicit natural workflow completion & Member 4 dashboard summary:")
        service.update_workflow_lifecycle(
            "sess-demo-01",
            WorkflowLifecycleUpdate(
                workflow_id="wf-demo",
                status=WorkflowStatus.COMPLETED,
                reason="Natural demo completion",
            ),
        )
        print(json.dumps(dashboard.build_incident_summary(incident_id), indent=2))
    finally:
        service.close()


if __name__ == "__main__":
    main()
