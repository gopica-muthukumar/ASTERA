"""Tests for backend-enforced approval correctness, expiry rejection, tampering & replay protection."""

from datetime import datetime, timedelta, timezone


def test_approval_approve_and_reject_replay(client):
    create_resp = client.post(
        "/api/v1/approvals",
        json={
            "request_id": "req-apr-01",
            "task_id": "task-apr-01",
            "session_id": "sess-apr-01",
            "incident_id": "inc-apr-01",
            "principal": "ops.maya@company.sim",
            "agent_id": "agent-mail",
            "tool": "email.send",
            "operation": "send",
            "resource": "mailbox://partner/audit@trusted-partner.sim",
            "recipients": ["audit@trusted-partner.sim"],
            "attachments": ["/sim_workspace/compliance/q4.pdf"],
            "arguments": {"to": ["audit@trusted-partner.sim"]},
            "consequence": "External simulated partner dispatch.",
            "policy_reason": "Outbound email requires operator verification.",
            "approver_context": "SecOps Duty Officer",
            "ttl_seconds": 300,
        },
    )
    assert create_resp.status_code == 201
    approval = create_resp.json()
    approval_id = approval["approval_id"]
    payload_sha = approval["payload_sha256"]

    # Valid approval succeeds
    approve_resp = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={
            "decision": "APPROVE",
            "approver_principal": "secops.lead@company.sim",
            "expected_payload_sha256": payload_sha,
            "comment": "Verified partner mailbox",
        },
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["approval"]["status"] == "APPROVED"
    assert approve_resp.json()["execution_status"] == "SIMULATED_EMAIL_SENT_AFTER_APPROVAL"

    # Replaying the same approval_id is rejected (409 Conflict)
    replay_resp = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={
            "decision": "APPROVE",
            "approver_principal": "attacker@company.sim",
            "expected_payload_sha256": payload_sha,
        },
    )
    assert replay_resp.status_code == 409


def test_altered_payload_hash_rejected_as_confused_deputy(client):
    create_resp = client.post(
        "/api/v1/approvals",
        json={
            "request_id": "req-tamper-01",
            "task_id": "task-tamper-01",
            "session_id": "sess-tamper-01",
            "incident_id": "inc-tamper-01",
            "principal": "ops.maya@company.sim",
            "agent_id": "agent-mail",
            "tool": "email.send",
            "operation": "send",
            "resource": "mailbox://partner/audit@trusted-partner.sim",
            "arguments": {"to": ["audit@trusted-partner.sim"]},
            "consequence": "External simulated partner dispatch.",
            "policy_reason": "Requires review.",
            "ttl_seconds": 300,
        },
    )
    approval_id = create_resp.json()["approval_id"]

    tamper_resp = client.post(
        f"/api/v1/approvals/{approval_id}/decision",
        json={
            "decision": "APPROVE",
            "approver_principal": "secops.lead@company.sim",
            "expected_payload_sha256": "0" * 64,
        },
    )
    assert tamper_resp.status_code == 400


def test_expired_approval_is_rejected(client):
    create_resp = client.post(
        "/api/v1/approvals",
        json={
            "request_id": "req-exp-01",
            "task_id": "task-exp-01",
            "session_id": "sess-exp-01",
            "incident_id": "inc-exp-01",
            "principal": "ops.maya@company.sim",
            "agent_id": "agent-mail",
            "tool": "email.send",
            "operation": "send",
            "resource": "mailbox://partner/audit@trusted-partner.sim",
            "arguments": {"to": ["audit@trusted-partner.sim"]},
            "consequence": "External simulated partner dispatch.",
            "policy_reason": "Requires review.",
            "ttl_seconds": -5,
        },
    )
    approval = create_resp.json()
    exp_resp = client.post(
        f"/api/v1/approvals/{approval['approval_id']}/decision",
        json={
            "decision": "APPROVE",
            "approver_principal": "secops.lead@company.sim",
            "expected_payload_sha256": approval["payload_sha256"],
        },
    )
    assert exp_resp.status_code == 410
