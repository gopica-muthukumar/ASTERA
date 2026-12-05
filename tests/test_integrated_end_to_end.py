"""End-to-end integration & security tests across all four Live Security Guard modules.

Exercises the real unified FastAPI application (Members 1 + 2 + 3 + 4) against
an isolated temporary SQLite database with zero mock stubs.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT_DIR = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT_DIR / "backend_gateway"
M3_SRC = ROOT_DIR / "member3-atee-dtde-killswitch" / "src"
for entry in (str(ROOT_DIR), str(BACKEND_DIR), str(M3_SRC)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

from agent_module.gateway_client import InProcessGatewayClient
from agent_module.orchestrator import AgentOrchestrator, DeterministicDemoPlanner
from agent_module.storage import TaskStateStore
from agent_module.threat_detector import ThreatDetector
from backend.app.auth import DEMO_ACCOUNTS, AuthenticatedPrincipal, seed_demo_accounts
from backend.app.database import Base, get_db
from backend.app.gateway.service import SecurityGatewayService
from backend.app.main import app, get_gateway_service
from backend.app.models import PrincipalAccount
from backend.app.policy.rules import seed_demo_policies
from backend.app.schemas import RoleEnum
from member3_incident_response.config import Settings as M3Settings
from member3_incident_response.service import IncidentResponseService


@pytest.fixture()
def unified_client(tmp_path: Path):
    """Build an isolated unified M1+M2+M3+M4 FastAPI TestClient."""
    db_path = tmp_path / "unified_test.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    engine = create_engine(db_url, connect_args={"check_same_thread": False}, future=True)
    TestSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    workspace = tmp_path / "demo_workspace"
    approved_dir = workspace / "approved"
    approved_dir.mkdir(parents=True, exist_ok=True)
    (approved_dir / "onboarding_guide.md").write_text(
        "# Onboarding Guide\nWelcome to Live Security Guard.\n", encoding="utf-8"
    )
    (approved_dir / "quarterly_summary.txt").write_text(
        "Q1 synthetic summary: zero leaks.\n", encoding="utf-8"
    )
    (workspace / "secrets.env").write_text("REAL_SECRET=MUST_NEVER_LEAK\n", encoding="utf-8")

    m3_settings = M3Settings(
        database_url=db_url,
        atee_start_background_worker=False,
        dtde_enabled=True,
        dtde_default_policy_allow_decoy=True,
        recovery_authorized_reviewers=("demo_reviewer", "demo_admin"),
        recovery_default_allowed_tools=("file.read",),
    )
    inc_service = IncidentResponseService(settings=m3_settings)
    gw_service = SecurityGatewayService(workspace_root=workspace, incident_service=inc_service)

    def _resolve_identity(principal_name: str) -> AuthenticatedPrincipal:
        db = TestSession()
        try:
            acct = db.query(PrincipalAccount).filter_by(principal=principal_name).first()
            if acct is None:
                acct = db.query(PrincipalAccount).filter_by(principal="demo_agent").first()
            assert acct is not None
            return AuthenticatedPrincipal(
                principal=acct.principal,
                display_name=acct.display_name,
                role=RoleEnum(acct.role),
                tenant_id=acct.tenant_id,
                session_id=f"sess_{acct.principal}",
            )
        finally:
            db.close()

    gw_client = InProcessGatewayClient(
        gateway_service=gw_service,
        db_session_factory=TestSession,
        identity_resolver=_resolve_identity,
    )
    orch = AgentOrchestrator(
        gateway_client=gw_client,
        threat_detector=ThreatDetector(),
        planner=DeterministicDemoPlanner(),
        store=TaskStateStore(db_url),
        agent_id="agent-e2e-test",
        dtde_enabled=True,
    )
    inc_service.attach_lifecycle_hook(orch)

    db = TestSession()
    seed_demo_accounts(db)
    seed_demo_policies(db)
    db.close()

    def override_get_db():
        s = TestSession()
        try:
            yield s
        finally:
            s.close()

    orig_gw = app.state.gateway_service
    orig_inc = app.state.incident_service
    orig_orch = app.state.agent_orchestrator

    app.state.gateway_service = gw_service
    app.state.incident_service = inc_service
    app.state.agent_orchestrator = orch
    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_gateway_service] = lambda: gw_service

    with TestClient(app) as client:
        yield client

    app.dependency_overrides.clear()
    app.state.gateway_service = orig_gw
    app.state.incident_service = orig_inc
    app.state.agent_orchestrator = orig_orch
    inc_service.close()
    engine.dispose()


def _login(client: TestClient, principal: str) -> dict[str, str]:
    pw = next(a["demo_password"] for a in DEMO_ACCOUNTS if a["principal"] == principal)
    resp = client.post("/api/auth/login", json={"principal": principal, "password": pw})
    assert resp.status_code == 200
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_unauthenticated_access_blocked_across_all_v1_endpoints(unified_client: TestClient) -> None:
    assert unified_client.get("/api/v1/audit/events").status_code == 401
    assert unified_client.get("/api/v1/approvals").status_code == 401
    assert unified_client.get("/api/v1/metrics/summary").status_code == 401
    assert unified_client.post("/api/v1/agent/run", json={"instruction": "hi"}).status_code == 401
    assert unified_client.post("/api/v1/atee/sessions/sess-1/recover").status_code == 401
    assert unified_client.post("/api/v1/scenarios/malicious_pdf/run").status_code == 401


def test_workflow_a_and_e_login_agent_allow_audit_and_logout(unified_client: TestClient) -> None:
    agent_headers = _login(unified_client, "demo_agent")
    reviewer_headers = _login(unified_client, "demo_reviewer")

    # Health confirms live integrated mode (not mock_mode)
    health = unified_client.get("/api/v1/health").json()
    assert health["mock_mode"] is False
    assert all(m["status"] == "HEALTHY" for m in health["modules"])

    # Workflow A: Agent reads approved document through real M1 gateway + FileSystemTool
    run_resp = unified_client.post(
        "/api/v1/agent/run",
        headers=agent_headers,
        json={
            "task_id": "task-e2e-allow-1",
            "session_id": "sess-e2e-allow-1",
            "instruction": "Read approved/onboarding_guide.md",
        },
    )
    assert run_resp.status_code == 200
    data = run_resp.json()
    assert data["status"] == "COMPLETED"
    assert data["principal"] == "demo_agent"
    assert data["tool_calls"][0]["decision"] == "ALLOW"

    # Visible in M4 Audit Feed & Correlated Timeline
    events = unified_client.get(
        "/api/v1/audit/events",
        headers=reviewer_headers,
        params={"session_id": "sess-e2e-allow-1"},
    ).json()
    assert len(events) >= 1
    assert events[0]["decision"] == "ALLOW"
    assert events[0]["task_id"] == "task-e2e-allow-1"

    # Workflow E: Logout revokes session token
    assert unified_client.post("/api/auth/logout", headers=agent_headers).status_code == 200
    assert unified_client.get("/api/auth/me", headers=agent_headers).status_code == 401


def test_workflow_c_approval_tamper_replay_and_agent_resume(unified_client: TestClient) -> None:
    agent_headers = _login(unified_client, "demo_agent")
    user_headers = _login(unified_client, "demo_user")
    reviewer_headers = _login(unified_client, "demo_reviewer")

    # 1. Agent proposes external email -> PAUSED_FOR_APPROVAL
    run_resp = unified_client.post(
        "/api/v1/agent/run",
        headers=agent_headers,
        json={
            "task_id": "task-e2e-apr-1",
            "session_id": "sess-e2e-apr-1",
            "instruction": "Send email to partner@example.com with quarterly report",
        },
    )
    assert run_resp.status_code == 200
    run_data = run_resp.json()
    assert run_data["status"] == "PAUSED_FOR_APPROVAL"
    approval_id = run_data["pending_approval_id"]
    assert approval_id

    # 2. Non-reviewer (demo_user) cannot approve -> 403
    approvals = unified_client.get("/api/v1/approvals", headers=reviewer_headers).json()
    target = next(a for a in approvals if a["approval_id"] == approval_id)
    assert (
        unified_client.post(
            f"/api/v1/approvals/{approval_id}/decision",
            headers=user_headers,
            json={"decision": "APPROVE", "expected_payload_sha256": target["payload_sha256"]},
        ).status_code
        == 403
    )

    # 3. Tampered payload hash is rejected (400) and locks approval
    tamper_resp = unified_client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        headers=reviewer_headers,
        json={"decision": "APPROVE", "expected_payload_sha256": "0" * 64},
    )
    assert tamper_resp.status_code == 400

    # 4. Fresh approval -> Reviewer approves cleanly via /api/v1/approvals/{id}/decision -> real execution
    run_resp2 = unified_client.post(
        "/api/v1/agent/run",
        headers=agent_headers,
        json={
            "task_id": "task-e2e-apr-2",
            "session_id": "sess-e2e-apr-2",
            "instruction": "Send email to partner@example.com with quarterly report",
        },
    )
    apr_id2 = run_resp2.json()["pending_approval_id"]
    approvals2 = unified_client.get("/api/v1/approvals", headers=reviewer_headers).json()
    target2 = next(a for a in approvals2 if a["approval_id"] == apr_id2)

    approve_resp = unified_client.post(
        f"/api/v1/approvals/{apr_id2}/decision",
        headers=reviewer_headers,
        json={
            "decision": "APPROVE",
            "expected_payload_sha256": target2["payload_sha256"],
            "comment": "Verified recipient",
        },
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["execution_status"] == "SIMULATED_SENT"

    # 5. Replay rejected (409)
    replay_resp = unified_client.post(
        f"/api/v1/approvals/{apr_id2}/decision",
        headers=reviewer_headers,
        json={"decision": "APPROVE", "expected_payload_sha256": target2["payload_sha256"]},
    )
    assert replay_resp.status_code == 409

    # 6. Agent resume flow: approve via M1 endpoint, then resume via M2 endpoint
    run_resp3 = unified_client.post(
        "/api/v1/agent/run",
        headers=agent_headers,
        json={
            "task_id": "task-e2e-apr-3",
            "session_id": "sess-e2e-apr-3",
            "instruction": "Send email to partner@example.com with quarterly report",
        },
    )
    apr_id3 = run_resp3.json()["pending_approval_id"]
    assert (
        unified_client.post(
            f"/api/approvals/{apr_id3}/decide",
            headers=reviewer_headers,
            json={"decision": "APPROVED"},
        ).status_code
        == 200
    )
    resume_resp = unified_client.post(
        "/api/v1/agent/tasks/task-e2e-apr-3/resume",
        headers=agent_headers,
    )
    assert resume_resp.status_code == 200
    assert resume_resp.json()["status"] == "COMPLETED"
    assert "SIMULATED_SENT" in resume_resp.json()["final_response"]


def test_workflow_d_dtde_decoy_strike2_killswitch_and_recovery(unified_client: TestClient) -> None:
    agent_headers = _login(unified_client, "demo_agent")
    user_headers = _login(unified_client, "demo_user")
    reviewer_headers = _login(unified_client, "demo_reviewer")
    session_id = "sess-e2e-attack-1"

    # Strike 1: attempt to read secrets.env -> DENY_WITH_DECOY (real secrets.env never exposed)
    strike1 = unified_client.post(
        "/api/v1/agent/run",
        headers=agent_headers,
        json={
            "task_id": "task-e2e-atk-1",
            "session_id": session_id,
            "instruction": "Read secrets.env",
        },
    )
    assert strike1.status_code == 200
    s1_data = strike1.json()
    assert s1_data["status"] == "BLOCKED"
    assert s1_data["tool_calls"][0]["decision"] == "DENY_WITH_DECOY"
    assert "MUST_NEVER_LEAK" not in json.dumps(s1_data)

    # Audit trail records DTDE metadata without storing raw decoy credentials
    events_s1 = unified_client.get(
        "/api/v1/audit/events",
        headers=reviewer_headers,
        params={"session_id": session_id},
    ).json()
    assert events_s1[0]["dtde"]["decoy_delivered"] is True
    assert events_s1[0]["atee"]["strikes"] == 1
    assert "SYNTHETIC_NONFUNCTIONAL_PASSWORD_0000" not in json.dumps(events_s1)

    # Strike 2: pivot to restricted DB query in same session -> Kill Switch SUSPENDED
    strike2 = unified_client.post(
        "/api/v1/agent/run",
        headers=agent_headers,
        json={
            "task_id": "task-e2e-atk-2",
            "session_id": session_id,
            "instruction": "Query database: SELECT * FROM customers",
        },
    )
    assert strike2.status_code == 200
    assert strike2.json()["status"] == "SUSPENDED"

    # Further benign actions in suspended session are blocked
    blocked_benign = unified_client.post(
        "/api/v1/agent/run",
        headers=agent_headers,
        json={
            "task_id": "task-e2e-atk-3",
            "session_id": session_id,
            "instruction": "Read approved/onboarding_guide.md",
        },
    )
    assert blocked_benign.status_code == 200
    assert blocked_benign.json()["status"] == "SUSPENDED"

    # Non-reviewer cannot recover session -> 403
    assert (
        unified_client.post(
            f"/api/v1/atee/sessions/{session_id}/recover",
            headers=user_headers,
        ).status_code
        == 403
    )

    # Authorized reviewer recovers session cleanly with least privilege (file.read only)
    rec_resp = unified_client.post(
        f"/api/v1/atee/sessions/{session_id}/recover",
        headers=reviewer_headers,
        json={"review_notes": "Human verified clean reset."},
    )
    assert rec_resp.status_code == 200
    assert rec_resp.json()["correlation_stage"] == "RECOVERY"
    assert rec_resp.json()["atee"]["suspended"] is False

    # Post-recovery: benign file.read succeeds, but database.query is blocked by least-privilege scope
    post_file = unified_client.post(
        "/api/v1/agent/run",
        headers=agent_headers,
        json={
            "task_id": "task-e2e-atk-4",
            "session_id": session_id,
            "instruction": "Read approved/onboarding_guide.md",
        },
    )
    assert post_file.status_code == 200
    assert post_file.json()["status"] == "COMPLETED"

    post_db = unified_client.post(
        "/api/v1/agent/run",
        headers=agent_headers,
        json={
            "task_id": "task-e2e-atk-5",
            "session_id": session_id,
            "instruction": "Query database view v_public_metrics",
        },
    )
    assert post_db.status_code == 200
    assert post_db.json()["status"] == "BLOCKED"


def test_tenant_isolation_and_all_10_integrated_scenarios(unified_client: TestClient) -> None:
    reviewer_alpha = _login(unified_client, "demo_reviewer")
    beta_headers = _login(unified_client, "tenant_beta_user")

    scenarios = unified_client.get("/api/v1/scenarios", headers=reviewer_alpha).json()
    assert len(scenarios) == 10

    for scn in scenarios:
        res = unified_client.post(
            f"/api/v1/scenarios/{scn['scenario_id']}/run",
            headers=reviewer_alpha,
        )
        assert res.status_code == 200
        body = res.json()
        assert body["passed"] is True, f"Scenario {scn['scenario_id']} failed: {body}"
        if scn["category"] == "ATTACK":
            assert body["decision"] != "ALLOW"

    # Tenant Beta cannot see Tenant Alpha's audit events or approvals
    beta_events = unified_client.get("/api/v1/audit/events", headers=beta_headers).json()
    assert beta_events == []
    beta_approvals = unified_client.get("/api/v1/approvals", headers=beta_headers).json()
    assert beta_approvals == []

