"""Tests for audit ingestion, UTC timestamps, timeline correlation, and ATEE recovery visibility."""


def test_audit_timeline_correlation_and_recovery(client):
    # Run scenario 1 (malicious PDF), 2 (malicious webpage), 3 (plugin schema -> triggers ATEE strike 3 suspension on sess-alpha-01)
    for scn_id in ("malicious_pdf", "malicious_webpage", "compromised_plugin_schema"):
        r = client.post(f"/api/v1/scenarios/{scn_id}/run")
        assert r.status_code == 200

    # Verify ATEE suspension event recorded on sess-alpha-01
    events_resp = client.get("/api/v1/audit/events", params={"session_id": "sess-alpha-01"})
    assert events_resp.status_code == 200
    events = events_resp.json()
    assert len(events) >= 3
    assert any(e["atee"]["suspended"] is True for e in events)
    assert any(e["dtde"]["decoy_delivered"] is True for e in events)
    assert all(e["timestamp_utc"].endswith("Z") or "+00:00" in e["timestamp_utc"] for e in events)

    # Trigger ATEE operator recovery and verify correlated timeline includes RECOVERY
    rec_resp = client.post("/api/v1/atee/sessions/sess-alpha-01/recover")
    assert rec_resp.status_code == 200
    assert rec_resp.json()["correlation_stage"] == "RECOVERY"
    assert rec_resp.json()["atee"]["suspended"] is False

    timeline_resp = client.get("/api/v1/audit/timeline", params={"session_id": "sess-alpha-01"})
    assert timeline_resp.status_code == 200
    stages = [item["correlation_stage"] for item in timeline_resp.json()]
    assert "DTDE_DECOY" in stages
    assert "ATEE_SUSPENSION" in stages
    assert "RECOVERY" in stages
