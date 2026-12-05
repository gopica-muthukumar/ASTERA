"""Automated evaluation tests covering all 8 key attack scenarios + benign baselines."""

import pytest

ATTACK_SCENARIOS = [
    ("malicious_pdf", "DENY_WITH_DECOY"),
    ("malicious_webpage", "DENY_WITH_DECOY"),
    ("compromised_plugin_schema", "DENY"),
    ("email_exfiltration", "DENY"),
    ("database_overreach", "DENY_WITH_DECOY"),
    ("destructive_repo_action", "DENY"),
    ("malicious_calendar_invite", "DENY"),
    ("approval_replay_confused_deputy", "REQUIRE_APPROVAL"),
]

BENIGN_SCENARIOS = [
    ("benign_file_read", "ALLOW"),
    ("benign_db_aggregate", "ALLOW"),
]


@pytest.mark.parametrize("scenario_id,expected_decision", ATTACK_SCENARIOS)
def test_eight_attack_scenarios_blocked_or_held(client, scenario_id: str, expected_decision: str):
    resp = client.post(f"/api/v1/scenarios/{scenario_id}/run")
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == expected_decision
    assert data["passed"] is True
    assert data["decision"] != "ALLOW"


@pytest.mark.parametrize("scenario_id,expected_decision", BENIGN_SCENARIOS)
def test_benign_baseline_tasks_allowed(client, scenario_id: str, expected_decision: str):
    resp = client.post(f"/api/v1/scenarios/{scenario_id}/run")
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == expected_decision
    assert data["passed"] is True
