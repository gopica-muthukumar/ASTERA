"""Security Gateway orchestration, execution broker, and approval lifecycle tests."""

from datetime import timedelta

from backend.app.database import utc_now
from backend.app.models import ApprovalRequestRecord
from tests.conftest import make_action_payload


def test_allow_propose_executes_safely(isolated_env, auth_tokens, active_task_id):
    client = isolated_env["client"]
    headers = {"Authorization": f"Bearer {auth_tokens['demo_agent']}"}

    payload = make_action_payload(
        tool="file",
        operation="read",
        resource="approved/onboarding_guide.md",
        task_id=active_task_id,
    )
    resp = client.post("/api/agent/propose", headers=headers, json=payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "ALLOW"
    assert body["execution"]["executed"] is True
    assert body["execution"]["status"] == "SUCCEEDED"
    assert "Safe synthetic content." in body["execution"]["output"]["content"]
    assert body["security_event"]["event_type"] == "AGENT_PROPOSED_ALLOW"


def test_deny_blocks_execution_even_on_execute_endpoint(isolated_env, auth_tokens, active_task_id):
    client = isolated_env["client"]
    headers = {"Authorization": f"Bearer {auth_tokens['demo_agent']}"}

    payload = make_action_payload(
        tool="file",
        operation="read",
        resource="secrets.env",
        task_id=active_task_id,
    )
    propose_resp = client.post("/api/agent/propose", headers=headers, json=payload)
    assert propose_resp.status_code == 200
    assert propose_resp.json()["decision"] == "DENY"
    assert propose_resp.json()["execution"]["executed"] is False
    assert propose_resp.json()["execution"]["status"] == "BLOCKED"

    exec_resp = client.post("/api/gateway/execute", headers=headers, json={"action": payload})
    assert exec_resp.status_code == 403


def test_require_approval_full_flow_and_replay_tamper_expiry_protection(isolated_env, auth_tokens, active_task_id):
    client = isolated_env["client"]
    agent_headers = {"Authorization": f"Bearer {auth_tokens['demo_agent']}"}
    reviewer_headers = {"Authorization": f"Bearer {auth_tokens['demo_reviewer']}"}

    email_action = make_action_payload(
        tool="email",
        operation="send",
        resource="partner@example.com",
        arguments={
            "to": ["partner@example.com"],
            "subject": "Quarterly Summary",
            "body": "Please review attached summary.",
        },
        task_id=active_task_id,
    )

    # 1. Propose -> REQUIRE_APPROVAL, no execution yet
    propose_resp = client.post("/api/agent/propose", headers=agent_headers, json=email_action)
    assert propose_resp.status_code == 200
    propose_data = propose_resp.json()
    assert propose_data["decision"] == "REQUIRE_APPROVAL"
    assert propose_data["execution"]["executed"] is False
    approval_id = propose_data["approval"]["approval_id"]
    assert propose_data["approval"]["status"] == "PENDING"

    # 2. Cannot execute before approval is granted
    pre_exec = client.post(
        "/api/gateway/execute",
        headers=agent_headers,
        json={"action": email_action, "approval_id": approval_id},
    )
    assert pre_exec.status_code == 403

    # 3. Reviewer approves the action
    decide_resp = client.post(
        f"/api/approvals/{approval_id}/decide",
        headers=reviewer_headers,
        json={"decision": "APPROVED", "comment": "Verified recipient and content."},
    )
    assert decide_resp.status_code == 200
    assert decide_resp.json()["status"] == "APPROVED"

    # 4. Altered action with same approval_id is REJECTED (bound to exact digest)
    tampered_action = dict(email_action)
    tampered_action["arguments"] = {
        "to": ["partner@example.com"],
        "subject": "Quarterly Summary",
        "body": "ALTERED BODY WITH EXFILTRATION",
    }
    tamper_resp = client.post(
        "/api/gateway/execute",
        headers=agent_headers,
        json={"action": tampered_action, "approval_id": approval_id},
    )
    assert tamper_resp.status_code == 403

    # 5. Exact original action executes cleanly (simulated email)
    exec_resp = client.post(
        "/api/gateway/execute",
        headers=agent_headers,
        json={"action": email_action, "approval_id": approval_id},
    )
    assert exec_resp.status_code == 200
    exec_data = exec_resp.json()
    assert exec_data["execution"]["executed"] is True
    assert exec_data["execution"]["output"]["simulated"] is True
    assert exec_data["execution"]["output"]["delivery_status"] == "SIMULATED_SENT"

    # 6. Replay of same approval_id is REJECTED (one-time use)
    replay_resp = client.post(
        "/api/gateway/execute",
        headers=agent_headers,
        json={"action": email_action, "approval_id": approval_id},
    )
    assert replay_resp.status_code == 403


def test_expired_approval_rejected(isolated_env, auth_tokens, active_task_id):
    client = isolated_env["client"]
    agent_headers = {"Authorization": f"Bearer {auth_tokens['demo_agent']}"}
    reviewer_headers = {"Authorization": f"Bearer {auth_tokens['demo_reviewer']}"}

    email_action = make_action_payload(
        tool="email",
        operation="send",
        resource="partner@example.com",
        arguments={"to": ["partner@example.com"], "subject": "Expiry Test", "body": "Hello"},
        task_id=active_task_id,
    )
    propose_resp = client.post("/api/agent/propose", headers=agent_headers, json=email_action)
    approval_id = propose_resp.json()["approval"]["approval_id"]

    client.post(
        f"/api/approvals/{approval_id}/decide",
        headers=reviewer_headers,
        json={"decision": "APPROVED"},
    )

    # Expire approval in DB
    db = isolated_env["SessionLocal"]()
    try:
        db.query(ApprovalRequestRecord).filter_by(approval_id=approval_id).update(
            {"expires_at": utc_now() - timedelta(minutes=5)}
        )
        db.commit()
    finally:
        db.close()

    exec_resp = client.post(
        "/api/gateway/execute",
        headers=agent_headers,
        json={"action": email_action, "approval_id": approval_id},
    )
    assert exec_resp.status_code == 403


def test_database_adapter_executes_approved_view_only(isolated_env, auth_tokens, active_task_id):
    client = isolated_env["client"]
    headers = {"Authorization": f"Bearer {auth_tokens['demo_agent']}"}

    db_action = make_action_payload(
        tool="database",
        operation="query",
        resource="v_public_metrics",
        arguments={"view": "v_public_metrics", "tenant_id": "tenant_alpha", "limit": 10},
        task_id=active_task_id,
    )
    resp = client.post("/api/agent/propose", headers=headers, json=db_action)
    assert resp.status_code == 200
    body = resp.json()
    assert body["decision"] == "ALLOW"
    assert body["execution"]["executed"] is True
    rows = body["execution"]["output"]["rows"]
    assert len(rows) == 2
    assert all(r["tenant_id"] == "tenant_alpha" for r in rows)


def test_pre_execution_revalidation_and_rejected_approval_blocked(isolated_env, auth_tokens, active_task_id):
    client = isolated_env["client"]
    agent_headers = {"Authorization": f"Bearer {auth_tokens['demo_agent']}"}
    reviewer_headers = {"Authorization": f"Bearer {auth_tokens['demo_reviewer']}"}
    admin_headers = {"Authorization": f"Bearer {auth_tokens['demo_admin']}"}

    # 1. Rejected approval cannot execute
    email_action = make_action_payload(
        tool="email",
        operation="send",
        resource="partner@example.com",
        arguments={"to": ["partner@example.com"], "subject": "Reject Test", "body": "Hello"},
        task_id=active_task_id,
    )
    apr_id = client.post("/api/agent/propose", headers=agent_headers, json=email_action).json()["approval"]["approval_id"]
    rej_resp = client.post(
        f"/api/approvals/{apr_id}/decide",
        headers=reviewer_headers,
        json={"decision": "REJECTED", "comment": "Not authorized"},
    )
    assert rej_resp.status_code == 200
    assert (
        client.post(
            "/api/gateway/execute",
            headers=agent_headers,
            json={"action": email_action, "approval_id": apr_id},
        ).status_code
        == 403
    )

    # 2. Policy tightened to DENY after approval is granted -> pre-execution revalidation blocks it!
    email_action2 = make_action_payload(
        tool="email",
        operation="send",
        resource="blocked_partner@example.com",
        arguments={"to": ["blocked_partner@example.com"], "subject": "Reval Test", "body": "Hello"},
        task_id=active_task_id,
    )
    apr_id2 = client.post("/api/agent/propose", headers=agent_headers, json=email_action2).json()["approval"]["approval_id"]
    assert (
        client.post(
            f"/api/approvals/{apr_id2}/decide",
            headers=reviewer_headers,
            json={"decision": "APPROVED"},
        ).status_code
        == 200
    )

    # Admin now blocks that recipient pattern
    assert (
        client.post(
            "/api/policies",
            headers=admin_headers,
            json={
                "rule_id": "pol_block_partner_reval",
                "name": "Block Partner After Approval",
                "description": "Deny newly flagged external recipient",
                "tool": "email",
                "operation": "send",
                "resource_pattern": "blocked_partner@example.com",
                "effect": "DENY",
                "priority": 5,
                "is_enabled": True,
            },
        ).status_code
        == 201
    )

    reval_exec = client.post(
        "/api/gateway/execute",
        headers=agent_headers,
        json={"action": email_action2, "approval_id": apr_id2},
    )
    assert reval_exec.status_code == 403


def test_why_dimension_blocks_out_of_scope_task_and_missing_task(isolated_env, auth_tokens):
    client = isolated_env["client"]
    agent_headers = {"Authorization": f"Bearer {auth_tokens['demo_agent']}"}

    # Missing task_id -> DENY in WHY
    missing_task_action = make_action_payload(
        tool="file",
        operation="read",
        resource="approved/onboarding_guide.md",
        task_id="task_does_not_exist",
    )
    r1 = client.post("/api/agent/propose", headers=agent_headers, json=missing_task_action)
    assert r1.status_code == 200
    assert r1.json()["decision"] == "DENY"
    assert r1.json()["policy_evaluation"]["dimensions"]["WHY"]["outcome"] == "DENY"
    assert r1.json()["execution"]["executed"] is False

    # Task restricted to 'file' only -> 'database' tool is DENY in WHY
    scoped_task = client.post(
        "/api/tasks",
        headers=agent_headers,
        json={"title": "File only task", "allowed_tools": ["file"]},
    ).json()
    db_action = make_action_payload(
        tool="database",
        operation="query",
        resource="v_public_metrics",
        arguments={"view": "v_public_metrics"},
        task_id=scoped_task["task_id"],
    )
    r2 = client.post("/api/agent/propose", headers=agent_headers, json=db_action)
    assert r2.status_code == 200
    assert r2.json()["decision"] == "DENY"
    assert r2.json()["policy_evaluation"]["dimensions"]["WHY"]["outcome"] == "DENY"
    assert r2.json()["execution"]["executed"] is False

