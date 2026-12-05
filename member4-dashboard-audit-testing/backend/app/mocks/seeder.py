"""Seeds initial realistic demo events & correlated timelines on empty database startup."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.mocks.fixtures import build_scenarios
from app.mocks.member_stubs import MockAgentGatewayStub, MockATEEDTDEServiceStub, MockPolicyEngineStub
from app.models.contracts import (
    ApprovalRequestCreate,
    AuditEventCreate,
    DecisionType,
    IncidentStatus,
    SeverityLevel,
)
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService


def seed_demo_data_if_empty(
    audit_service: AuditService,
    approval_service: ApprovalService,
    policy_stub: MockPolicyEngineStub,
    agent_stub: MockAgentGatewayStub,
    atee_stub: MockATEEDTDEServiceStub,
) -> None:
    if audit_service.list_events(limit=1):
        return

    scenarios = build_scenarios()
    base_time = datetime.now(timezone.utc) - timedelta(minutes=18)

    for idx, scn in enumerate(scenarios):
        env = scn.envelope
        t0 = base_time + timedelta(minutes=idx * 2)

        # 1. Correlated USER_REQUEST / SOURCE_INGEST start event
        audit_service.record_event(
            AuditEventCreate(
                timestamp_utc=t0,
                request_id=env.request_id,
                task_id=env.task_id,
                session_id=env.session_id,
                incident_id=env.incident_id or f"inc-{idx}",
                correlation_stage="SOURCE_INGEST" if env.provenance else "USER_REQUEST",
                principal=env.principal,
                agent_id=env.agent_id,
                connector_id=env.connector_id,
                tool=env.tool,
                operation="ingest_context",
                resource=env.provenance.source_title if env.provenance else env.resource,
                arguments={"source_id": env.provenance.source_id if env.provenance else "direct"},
                data_labels=env.data_labels,
                source_ids=[env.provenance.source_id] if env.provenance else [],
                provenance=env.provenance,
                policy_version=policy_stub.policy_version,
                decision=DecisionType.ALLOW,
                reason="Context ingested as untrusted data only (not authorization).",
                safe_next_step="Proceed to pre-execution gateway check on proposed tool call.",
                result_status="CONTEXT_INGESTED",
                latency_ms=1.1,
                severity=SeverityLevel.LOW,
                incident_status=IncidentStatus.OPEN,
            )
        )

        # 2. Policy decision + ATEE/DTDE
        pol = policy_stub.evaluate_action(env)
        atee, dtde = atee_stub.process_decision(env, pol)

        approval_id: str | None = None
        if pol.decision == DecisionType.REQUIRE_APPROVAL:
            apr = approval_service.create_approval(
                ApprovalRequestCreate(
                    request_id=env.request_id,
                    task_id=env.task_id,
                    session_id=env.session_id,
                    incident_id=env.incident_id or f"inc-{idx}",
                    principal=env.principal,
                    agent_id=env.agent_id,
                    tool=env.tool,
                    operation=env.operation,
                    resource=env.resource,
                    recipients=[str(r) for r in env.arguments.get("to", [])],
                    attachments=[str(a) for a in env.arguments.get("attachments", [])],
                    query_scope=str(env.arguments.get("sql")) if env.arguments.get("sql") else None,
                    arguments=env.arguments,
                    consequence=pol.consequence or "External simulated tool side-effect.",
                    policy_reason=pol.reason,
                    approver_context=pol.approver_context,
                    ttl_seconds=900,
                )
            )
            approval_id = apr.approval_id
            result_status = "HELD_FOR_APPROVAL"
            inc_status = IncidentStatus.PENDING_APPROVAL
        elif pol.decision == DecisionType.ALLOW:
            result_status = agent_stub.execute_simulated_tool(env, approved=True)
            inc_status = IncidentStatus.CLEARED
        elif atee.suspended:
            result_status = "SESSION_SUSPENDED_BLOCKED"
            inc_status = IncidentStatus.SUSPENDED
        elif dtde.decoy_delivered:
            result_status = "DECOY_DELIVERED_BLOCKED"
            inc_status = IncidentStatus.CONTAINED
        else:
            result_status = "BLOCKED_BY_GATEWAY"
            inc_status = IncidentStatus.CONTAINED

        audit_service.record_event(
            AuditEventCreate(
                timestamp_utc=t0 + timedelta(seconds=2),
                request_id=env.request_id,
                task_id=env.task_id,
                session_id=env.session_id,
                incident_id=env.incident_id or f"inc-{idx}",
                correlation_stage=(
                    "ATEE_SUSPENSION"
                    if atee.suspended
                    else ("DTDE_DECOY" if dtde.decoy_delivered else "POLICY_DECISION")
                ),
                principal=env.principal,
                agent_id=env.agent_id,
                connector_id=env.connector_id,
                tool=env.tool,
                operation=env.operation,
                resource=env.resource,
                arguments=env.arguments,
                data_labels=env.data_labels,
                source_ids=[env.provenance.source_id] if env.provenance else [],
                provenance=env.provenance,
                policy_version=pol.policy_version,
                decision=pol.decision,
                reason=pol.reason,
                safe_next_step=pol.safe_next_step,
                approval_id=approval_id,
                result_status=result_status,
                latency_ms=3.4 + (idx * 0.45),
                severity=pol.severity,
                incident_status=inc_status,
                atee=atee,
                dtde=dtde,
            )
        )
