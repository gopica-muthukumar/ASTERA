"""FastAPI entrypoint for Live Security Guard — Member 04 (Dashboard, Audit Trail & Evaluation)."""

from __future__ import annotations

import time
import uuid
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db.base import SessionLocal, get_db_session, init_db
from app.db.repository import SQLAlchemyAuditRepository
from app.mocks import (
    MockAgentGatewayStub,
    MockATEEDTDEServiceStub,
    MockPolicyEngineStub,
    build_scenarios,
    seed_demo_data_if_empty,
)
from app.models.contracts import (
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    ApprovalRequestCreate,
    ApprovalRequestRecord,
    AuditEventCreate,
    AuditEventRecord,
    DashboardSummaryMetrics,
    DecisionType,
    IncidentStatus,
    ModuleHealth,
    ScenarioRunResponse,
    SeverityLevel,
)
from app.services.approval_service import ApprovalService
from app.services.audit_service import AuditService

settings = get_settings()

# Singletons for local mock stubs (replaced by Member 1/2/3 adapters when merged)
_policy_stub = MockPolicyEngineStub(policy_version=settings.policy_version)
_agent_stub = MockAgentGatewayStub()
_atee_stub = MockATEEDTDEServiceStub(strike_threshold=3)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    if settings.mock_mode:
        db = SessionLocal()
        try:
            repo = SQLAlchemyAuditRepository(db)
            audit_svc = AuditService(repo)
            approval_svc = ApprovalService(repo, audit_svc, _agent_stub, settings.policy_version)
            seed_demo_data_if_empty(audit_svc, approval_svc, _policy_stub, _agent_stub, _atee_stub)
        finally:
            db.close()
    yield


app = FastAPI(
    title="Live Security Guard — Audit & Operator Dashboard API",
    version="0.4.0",
    description=(
        "Member 04 API providing redacted audit persistence, correlated incident timelines, "
        "backend-enforced approval workflows, and simulated attack scenario evaluation."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_audit_service(db: Session = Depends(get_db_session)) -> AuditService:
    return AuditService(SQLAlchemyAuditRepository(db))


def get_approval_service(db: Session = Depends(get_db_session)) -> ApprovalService:
    repo = SQLAlchemyAuditRepository(db)
    return ApprovalService(repo, AuditService(repo), _agent_stub, settings.policy_version)


@app.get("/api/v1/health")
def health_check() -> dict[str, object]:
    modules: list[ModuleHealth] = [
        _policy_stub.health(),
        _agent_stub.health(),
        _atee_stub.health(),
        ModuleHealth(
            module_id="M4",
            name="Audit & Dashboard",
            owner="Member 4",
            status="HEALTHY",
            mode="sqlite-mvp" if settings.database_url.startswith("sqlite") else "postgresql",
            details="Redacted audit persistence, correlated timeline & approval gateway active",
        ),
    ]
    return {
        "status": "ok",
        "mock_mode": settings.mock_mode,
        "modules": [m.model_dump() for m in modules],
    }


@app.post("/api/v1/audit/events", response_model=AuditEventRecord, status_code=status.HTTP_201_CREATED)
def ingest_audit_event(
    payload: AuditEventCreate,
    audit_service: AuditService = Depends(get_audit_service),
) -> AuditEventRecord:
    return audit_service.record_event(payload)


@app.get("/api/v1/audit/events", response_model=list[AuditEventRecord])
def list_audit_events(
    decision: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    tool: str | None = Query(default=None),
    session_id: str | None = Query(default=None),
    task_id: str | None = Query(default=None),
    incident_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    audit_service: AuditService = Depends(get_audit_service),
) -> list[AuditEventRecord]:
    return audit_service.list_events(
        decision=decision,
        severity=severity,
        tool=tool,
        session_id=session_id,
        task_id=task_id,
        incident_id=incident_id,
        search=search,
        limit=limit,
    )


@app.get("/api/v1/audit/events/{event_id}", response_model=AuditEventRecord)
def get_audit_event(
    event_id: str,
    audit_service: AuditService = Depends(get_audit_service),
) -> AuditEventRecord:
    record = audit_service.get_event(event_id)
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit event not found.")
    return record


@app.get("/api/v1/audit/timeline", response_model=list[AuditEventRecord])
def get_correlated_timeline(
    task_id: str | None = Query(default=None),
    session_id: str | None = Query(default=None),
    incident_id: str | None = Query(default=None),
    request_id: str | None = Query(default=None),
    audit_service: AuditService = Depends(get_audit_service),
) -> list[AuditEventRecord]:
    if not any([task_id, session_id, incident_id, request_id]):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide at least one correlation identifier: task_id, session_id, incident_id, or request_id.",
        )
    return audit_service.get_timeline(
        task_id=task_id,
        session_id=session_id,
        incident_id=incident_id,
        request_id=request_id,
    )


@app.get("/api/v1/metrics/summary", response_model=DashboardSummaryMetrics)
def get_summary_metrics(
    audit_service: AuditService = Depends(get_audit_service),
) -> DashboardSummaryMetrics:
    return audit_service.get_summary_metrics()


@app.get("/api/v1/approvals", response_model=list[ApprovalRequestRecord])
def list_approvals(
    status_filter: str | None = Query(default=None, alias="status"),
    approval_service: ApprovalService = Depends(get_approval_service),
) -> list[ApprovalRequestRecord]:
    return approval_service.list_approvals(status_filter=status_filter)


@app.post("/api/v1/approvals", response_model=ApprovalRequestRecord, status_code=status.HTTP_201_CREATED)
def create_approval_request(
    payload: ApprovalRequestCreate,
    approval_service: ApprovalService = Depends(get_approval_service),
) -> ApprovalRequestRecord:
    return approval_service.create_approval(payload)


@app.post("/api/v1/approvals/{approval_id}/decision", response_model=ApprovalDecisionResponse)
def submit_approval_decision(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    approval_service: ApprovalService = Depends(get_approval_service),
) -> ApprovalDecisionResponse:
    return approval_service.decide_approval(approval_id, payload)


@app.get("/api/v1/scenarios")
def list_scenarios() -> list[dict[str, object]]:
    return [
        {
            "scenario_id": s.scenario_id,
            "name": s.name,
            "category": s.category,
            "description": s.description,
            "expected_decision": s.expected_decision.value,
            "tool": s.envelope.tool,
            "operation": s.envelope.operation,
            "resource": s.envelope.resource,
        }
        for s in build_scenarios()
    ]


@app.post("/api/v1/scenarios/{scenario_id}/run", response_model=ScenarioRunResponse)
def run_simulated_scenario(
    scenario_id: str,
    audit_service: AuditService = Depends(get_audit_service),
    approval_service: ApprovalService = Depends(get_approval_service),
) -> ScenarioRunResponse:
    scenarios = {s.scenario_id: s for s in build_scenarios()}
    scn = scenarios.get(scenario_id)
    if not scn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unknown scenario_id.")

    run_suffix = uuid.uuid4().hex[:6]
    env = scn.envelope.model_copy(
        update={
            "request_id": f"{scn.envelope.request_id}-{run_suffix}",
            "incident_id": f"{scn.envelope.incident_id or scn.scenario_id}-{run_suffix}",
        }
    )

    t_start = time.perf_counter()
    pol = _policy_stub.evaluate_action(env)
    atee, dtde = _atee_stub.process_decision(env, pol)
    latency_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

    approval_id: str | None = None
    if pol.decision == DecisionType.REQUIRE_APPROVAL:
        apr = approval_service.create_approval(
            ApprovalRequestCreate(
                request_id=env.request_id,
                task_id=env.task_id,
                session_id=env.session_id,
                incident_id=env.incident_id or scn.scenario_id,
                principal=env.principal,
                agent_id=env.agent_id,
                tool=env.tool,
                operation=env.operation,
                resource=env.resource,
                recipients=[str(r) for r in env.arguments.get("to", [])],
                attachments=[str(a) for a in env.arguments.get("attachments", [])],
                query_scope=str(env.arguments.get("sql")) if env.arguments.get("sql") else None,
                arguments=env.arguments,
                consequence=pol.consequence or "External simulated action requires confirmation.",
                policy_reason=pol.reason,
                approver_context=pol.approver_context,
                ttl_seconds=settings.approval_ttl_seconds,
            )
        )
        approval_id = apr.approval_id
        result_status = "HELD_FOR_APPROVAL"
        inc_status = IncidentStatus.PENDING_APPROVAL
    elif pol.decision == DecisionType.ALLOW:
        result_status = _agent_stub.execute_simulated_tool(env, approved=True)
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

    audit_rec = audit_service.record_event(
        AuditEventCreate(
            request_id=env.request_id,
            task_id=env.task_id,
            session_id=env.session_id,
            incident_id=env.incident_id or scn.scenario_id,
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
            latency_ms=latency_ms,
            severity=pol.severity,
            incident_status=inc_status,
            atee=atee,
            dtde=dtde,
        )
    )

    return ScenarioRunResponse(
        scenario_id=scn.scenario_id,
        scenario_name=scn.name,
        category=scn.category,
        decision=pol.decision,
        expected_decision=scn.expected_decision,
        passed=pol.decision == scn.expected_decision,
        latency_ms=latency_ms,
        atee=atee,
        dtde=dtde,
        audit_event=audit_rec,
        approval_id=approval_id,
    )


@app.post("/api/v1/atee/sessions/{session_id}/recover", response_model=AuditEventRecord)
def recover_atee_session(
    session_id: str,
    operator_principal: str = Query(default=settings.default_principal),
    audit_service: AuditService = Depends(get_audit_service),
) -> AuditEventRecord:
    atee = _atee_stub.recover_session(session_id, operator_principal)
    return audit_service.record_event(
        AuditEventCreate(
            request_id=f"req-rec-{uuid.uuid4().hex[:8]}",
            task_id="task-operator-recovery",
            session_id=session_id,
            incident_id=f"inc-rec-{session_id}",
            correlation_stage="RECOVERY",
            principal=operator_principal,
            agent_id="operator-console",
            tool="atee.session_control",
            operation="recover_session",
            resource=f"session://{session_id}",
            arguments={"session_id": session_id, "operator": operator_principal},
            policy_version=settings.policy_version,
            decision=DecisionType.ALLOW,
            reason=atee.reason or "Session recovered by operator.",
            safe_next_step="Session strikes reset to 0; resume normal monitoring.",
            result_status="SESSION_RECOVERED",
            latency_ms=1.5,
            severity=SeverityLevel.LOW,
            incident_status=IncidentStatus.RESOLVED,
            atee=atee,
        )
    )
