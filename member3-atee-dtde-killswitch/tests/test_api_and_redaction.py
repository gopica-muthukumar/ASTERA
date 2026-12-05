"""Tests for FastAPI endpoints and secret redaction across persistence and audit APIs."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from member3_incident_response.app import create_app
from member3_incident_response.config import Settings
from member3_incident_response.mocks import MockOrchestratorStub
from member3_incident_response.redaction import REDACTED


def test_api_end_to_end_and_secret_redaction(tmp_path) -> None:
    db_file = tmp_path / "api_test.db"
    settings = Settings(
        database_url=f"sqlite:///{db_file.as_posix()}",
        atee_check_interval_seconds=0.05,
        atee_intensive_window_seconds=0.20,
        atee_extended_window_seconds=0.40,
        atee_start_background_worker=False,
    )
    app = create_app(settings=settings, lifecycle_hook=MockOrchestratorStub())

    raw_secret_token = "sk-live-secret-token-999888777"
    raw_password = "SuperSecretPassword123!"

    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        # Strike 1 with sensitive secrets in arguments/metadata -> must be redacted!
        resp1 = client.post(
            "/api/v1/incidents/events",
            json={
                "envelope": {
                    "request_id": "req-api-1",
                    "task_id": "task-api",
                    "session_id": "sess-api-1",
                    "workflow_id": "wf-api-1",
                    "principal": "user-bob",
                    "agent_id": "agent-web",
                    "tool": "file.read",
                    "operation": "read",
                    "resource": ".env",
                    "arguments": {
                        "api_key": raw_secret_token,
                        "note": f"Bearer {raw_secret_token}",
                    },
                    "data_labels": ["secret"],
                    "provenance": {"source": "untrusted_doc"},
                },
                "gateway_decision": "DENY",
                "suspicious": True,
                "reason": "unauthorized_resource",
                "rule_id": "gw-api-01",
                "policy_allows_decoy": True,
                "metadata": {"password": raw_password},
            },
        )
        assert resp1.status_code == 200
        body1 = resp1.json()
        assert body1["action_decision"] == "DENY_WITH_DECOY"
        assert body1["dtde_response"]["decoy_metadata"]["authorizes_real_resource"] is False
        incident_id = body1["incident"]["incident_id"]

        # Verify secrets are redacted in incident query and event logs.
        inc_resp = client.get(f"/api/v1/incidents/{incident_id}")
        assert inc_resp.status_code == 200
        inc_text = json.dumps(inc_resp.json())
        assert raw_secret_token not in inc_text
        assert raw_password not in inc_text
        assert REDACTED in inc_text

        events_resp = client.get(f"/api/v1/incidents/{incident_id}/events")
        assert events_resp.status_code == 200
        events_text = json.dumps(events_resp.json())
        assert raw_secret_token not in events_text
        assert raw_password not in events_text

        # Strike 2 triggers forced suspension.
        resp2 = client.post(
            "/api/v1/incidents/events",
            json={
                "envelope": {
                    "request_id": "req-api-2",
                    "task_id": "task-api",
                    "session_id": "sess-api-1",
                    "workflow_id": "wf-api-1",
                    "principal": "user-bob",
                    "agent_id": "agent-web",
                    "tool": "database.query",
                    "operation": "query",
                    "resource": "users_credentials",
                },
                "gateway_decision": "DENY",
                "suspicious": True,
                "reason": "alternate_tool_pivot",
                "rule_id": "gw-api-02",
            },
        )
        assert resp2.status_code == 200
        assert resp2.json()["session_suspended"] is True

        # Unauthorized recovery returns 403.
        bad_recover = client.post(
            f"/api/v1/incidents/{incident_id}/recover",
            json={
                "reviewer_id": "not-an-admin",
                "review_approved": True,
                "review_notes": "Attempt",
                "clean_context_id": "ctx-bad",
            },
        )
        assert bad_recover.status_code == 403

        # Authorized recovery returns 200.
        ok_recover = client.post(
            f"/api/v1/incidents/{incident_id}/recover",
            json={
                "reviewer_id": "sec-reviewer-01",
                "review_approved": True,
                "review_notes": "Human reviewed and approved clean least-privilege restart.",
                "clean_context_id": "ctx-clean-99",
            },
        )
        assert ok_recover.status_code == 200
        assert ok_recover.json()["recovered"] is True

        # Decoy audit metadata recorded.
        decoys_resp = client.get("/api/v1/sessions/sess-api-1/decoys")
        assert decoys_resp.status_code == 200
        assert len(decoys_resp.json()) == 1
