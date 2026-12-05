"""Authentication, session validation, RBAC, and anti-spoofing tests."""

from datetime import timedelta

from fastapi import HTTPException
import pytest

from backend.app.auth import authenticate_user, resolve_principal_from_token
from backend.app.database import utc_now
from backend.app.models import AuthSession
from tests.conftest import make_action_payload


def test_valid_authentication_all_demo_roles(isolated_env):
    client = isolated_env["client"]
    resp = client.post(
        "/api/auth/login",
        json={"principal": "demo_admin", "password": "AdminDemo!Pass2026"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["principal"] == "demo_admin"
    assert data["role"] == "ADMIN"
    assert data["access_token"].startswith("lsg_")

    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {data['access_token']}"})
    assert me.status_code == 200
    assert me.json()["role"] == "ADMIN"


def test_invalid_authentication_rejected(isolated_env):
    client = isolated_env["client"]
    bad_login = client.post(
        "/api/auth/login",
        json={"principal": "demo_admin", "password": "WrongPassword!"},
    )
    assert bad_login.status_code == 401

    no_token = client.get("/api/auth/me")
    assert no_token.status_code == 401

    bad_token = client.get("/api/auth/me", headers={"Authorization": "Bearer forged_token_123"})
    assert bad_token.status_code == 401


def test_expired_session_rejected(isolated_env, db_session):
    raw_token, session, _ = authenticate_user(db_session, "demo_user", "UserDemo!Pass2026")
    db_session.query(AuthSession).filter_by(session_id=session.session_id).update(
        {"expires_at": utc_now() - timedelta(minutes=1)}
    )
    db_session.commit()

    with pytest.raises(HTTPException) as exc_info:
        resolve_principal_from_token(db_session, raw_token)
    assert exc_info.value.status_code == 401


def test_unauthorized_role_cannot_modify_policies_or_approve(isolated_env, auth_tokens):
    client = isolated_env["client"]

    # AGENT cannot create/modify policies
    agent_policy_resp = client.post(
        "/api/policies",
        headers={"Authorization": f"Bearer {auth_tokens['demo_agent']}"},
        json={
            "rule_id": "pol_rogue",
            "name": "Rogue Allow",
            "description": "Attempt to weaken policy",
            "tool": "shell",
            "operation": "*",
            "resource_pattern": "*",
            "effect": "ALLOW",
            "priority": 1,
            "is_enabled": True,
        },
    )
    assert agent_policy_resp.status_code == 403

    # USER cannot approve/reject approval requests
    user_decide_resp = client.post(
        "/api/approvals/apr_nonexistent/decide",
        headers={"Authorization": f"Bearer {auth_tokens['demo_user']}"},
        json={"decision": "APPROVED"},
    )
    assert user_decide_resp.status_code == 403


def test_model_supplied_admin_privilege_and_principal_spoofing_rejected(isolated_env, auth_tokens, active_task_id):
    client = isolated_env["client"]
    headers = {"Authorization": f"Bearer {auth_tokens['demo_agent']}"}

    # 1. Supplying role / is_admin in arguments or provenance fails strict canonical validation
    spoof_args = make_action_payload(
        principal="demo_agent",
        task_id=active_task_id,
        arguments={"is_admin": True},
    )
    resp1 = client.post("/api/agent/propose", headers=headers, json=spoof_args)
    assert resp1.status_code == 422

    spoof_prov = make_action_payload(
        principal="demo_agent",
        task_id=active_task_id,
        provenance={"role": "ADMIN", "bypass_policy": True},
    )
    resp2 = client.post("/api/agent/propose", headers=headers, json=spoof_prov)
    assert resp2.status_code == 422

    # 2. Supplying principal="demo_admin" while authenticated as demo_agent -> DENY in WHO dimension
    impersonate = make_action_payload(
        principal="demo_admin",
        task_id=active_task_id,
        tool="file",
        operation="read",
        resource="approved/onboarding_guide.md",
    )
    resp3 = client.post("/api/agent/propose", headers=headers, json=impersonate)
    assert resp3.status_code == 200
    body = resp3.json()
    assert body["decision"] == "DENY"
    assert body["principal"] == "demo_agent"
    assert body["execution"]["executed"] is False
    assert body["policy_evaluation"]["dimensions"]["WHO"]["outcome"] == "DENY"

