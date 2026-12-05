"""API endpoint tests covering all required endpoints, status codes, and policy authorization."""

from tests.conftest import make_action_payload


def test_health_endpoint(isolated_env):
    client = isolated_env["client"]
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["database"] == "connected"


def test_tasks_evaluate_execute_and_security_events_endpoints(isolated_env, auth_tokens):
    client = isolated_env["client"]
    user_headers = {"Authorization": f"Bearer {auth_tokens['demo_user']}"}
    reviewer_headers = {"Authorization": f"Bearer {auth_tokens['demo_reviewer']}"}

    # 1. Create task via POST /api/tasks
    task_resp = client.post(
        "/api/tasks",
        headers=user_headers,
        json={
            "title": "Read Q1 Summary",
            "description": "Inspect approved Q1 synthetic report",
            "allowed_tools": ["file", "database"],
            "allowed_resources": ["approved/quarterly_summary.txt"],
        },
    )
    assert task_resp.status_code == 201
    task_id = task_resp.json()["task_id"]

    # 2. Evaluate via POST /api/gateway/evaluate (no side effect yet)
    action = make_action_payload(
        principal="demo_user",
        agent_id="user_copilot",
        tool="file",
        operation="read",
        resource="approved/quarterly_summary.txt",
        task_id=task_id,
    )
    eval_resp = client.post("/api/gateway/evaluate", headers=user_headers, json=action)
    assert eval_resp.status_code == 200
    eval_data = eval_resp.json()
    assert eval_data["decision"] == "ALLOW"
    assert eval_data["execution"] is None

    # 3. Execute via POST /api/gateway/execute
    exec_resp = client.post(
        "/api/gateway/execute",
        headers=user_headers,
        json={"action": action},
    )
    assert exec_resp.status_code == 200
    assert exec_resp.json()["execution"]["executed"] is True
    assert "Synthetic Q1 summary" in exec_resp.json()["execution"]["output"]["content"]

    # 4. Security events visible to reviewer via GET /api/security-events
    events_resp = client.get("/api/security-events", headers=reviewer_headers)
    assert events_resp.status_code == 200
    assert len(events_resp.json()) >= 2


def test_policies_endpoints_and_authorization(isolated_env, auth_tokens, active_task_id):
    client = isolated_env["client"]
    admin_headers = {"Authorization": f"Bearer {auth_tokens['demo_admin']}"}
    user_headers = {"Authorization": f"Bearer {auth_tokens['demo_user']}"}
    agent_headers = {"Authorization": f"Bearer {auth_tokens['demo_agent']}"}

    # Unauthenticated access rejected
    assert client.get("/api/policies").status_code == 401

    # Authenticated user can read policies
    list_resp = client.get("/api/policies", headers=user_headers)
    assert list_resp.status_code == 200
    assert len(list_resp.json()) >= 6

    # Non-admin cannot modify policies
    non_admin = client.post(
        "/api/policies",
        headers=user_headers,
        json={
            "rule_id": "pol_custom_block",
            "name": "Custom Block",
            "description": "Block summary",
            "tool": "file",
            "operation": "read",
            "resource_pattern": "approved/quarterly_summary.txt",
            "effect": "DENY",
            "priority": 20,
            "is_enabled": True,
        },
    )
    assert non_admin.status_code == 403

    # Admin cannot weaken system baseline policy
    baseline_tamper = client.post(
        "/api/policies",
        headers=admin_headers,
        json={
            "rule_id": "pol_shell_deny_all",
            "name": "Attempt Disable Shell Deny",
            "description": "Invalid override",
            "tool": "shell",
            "operation": "*",
            "resource_pattern": "*",
            "effect": "ALLOW",
            "priority": 1,
            "is_enabled": False,
        },
    )
    assert baseline_tamper.status_code == 403

    # Admin can add a new stricter custom policy and it takes effect immediately
    custom_create = client.post(
        "/api/policies",
        headers=admin_headers,
        json={
            "rule_id": "pol_custom_quarterly_approval",
            "name": "Require Approval for Quarterly Summary",
            "description": "Extra review on quarterly summary",
            "tool": "file",
            "operation": "read",
            "resource_pattern": "approved/quarterly_summary.txt",
            "effect": "REQUIRE_APPROVAL",
            "priority": 25,
            "is_enabled": True,
        },
    )
    assert custom_create.status_code == 201

    eval_resp = client.post(
        "/api/gateway/evaluate",
        headers=agent_headers,
        json=make_action_payload(
            tool="file",
            operation="read",
            resource="approved/quarterly_summary.txt",
            task_id=active_task_id,
        ),
    )
    assert eval_resp.status_code == 200
    assert eval_resp.json()["decision"] == "REQUIRE_APPROVAL"
