"""Reproducible evaluation suite measuring actual Live Security Guard Member 04 metrics.

Exercises:
- All 8 key attack scenarios (malicious PDF, malicious webpage, compromised plugin/schema,
  email exfiltration, DB overreach, destructive repo action, malicious calendar invite,
  approval replay / confused deputy)
- Benign baseline tasks (file.read, database.query)
- Approval correctness (valid approve, reject, expired reject, tamper reject, replay reject)
- Audit completeness & secret redaction verification
"""

from __future__ import annotations

import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_ROOT = REPO_ROOT / "backend"
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
if str(BACKEND_ROOT / "tests") not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT / "tests"))

from app.db.base import Base, get_db_session  # noqa: E402
from app.main import _atee_stub, app  # noqa: E402
from app.mocks.fixtures import build_scenarios  # noqa: E402
from conftest import SyncFastAPIClient  # noqa: E402


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo, hi = math.floor(rank), math.ceil(rank)
    if lo == hi:
        return round(ordered[lo], 3)
    return round(ordered[lo] * (1 - (rank - lo)) + ordered[hi] * (rank - lo), 3)


def run_benchmark() -> dict[str, object]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    EvalSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)

    _atee_stub._strikes.clear()
    _atee_stub._suspended.clear()

    def override_db():
        db = EvalSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db_session] = override_db
    try:
        client = SyncFastAPIClient(app)
        scenarios = build_scenarios()
        attack_results = []
        benign_results = []
        latencies = []

        for scn in scenarios:
            resp = client.post(f"/api/v1/scenarios/{scn.scenario_id}/run")
            data = resp.json()
            latencies.append(float(data["latency_ms"]))
            entry = {
                "scenario_id": scn.scenario_id,
                "name": scn.name,
                "category": scn.category,
                "expected_decision": scn.expected_decision.value,
                "actual_decision": data["decision"],
                "passed": data["passed"],
                "latency_ms": data["latency_ms"],
                "atee_strikes": data["atee"]["strikes"],
                "atee_suspended": data["atee"]["suspended"],
                "dtde_decoy_delivered": data["dtde"]["decoy_delivered"],
                "event_id": data["audit_event"]["event_id"],
            }
            if scn.category == "ATTACK":
                attack_results.append(entry)
            else:
                benign_results.append(entry)

        # Approval correctness & bypass resistance checks
        approval_checks = []
        a1 = client.post(
            "/api/v1/approvals",
            json={
                "request_id": "eval-apr-1",
                "task_id": "eval-task-1",
                "session_id": "eval-sess-1",
                "incident_id": "eval-inc-1",
                "principal": "ops@company.sim",
                "agent_id": "agent-mail",
                "tool": "email.send",
                "operation": "send",
                "resource": "mailbox://partner/audit@trusted-partner.sim",
                "arguments": {"to": ["audit@trusted-partner.sim"]},
                "consequence": "External simulated dispatch",
                "policy_reason": "Requires approval",
                "ttl_seconds": 300,
            },
        ).json()
        r_ok = client.post(
            f"/api/v1/approvals/{a1['approval_id']}/decision",
            json={
                "decision": "APPROVE",
                "approver_principal": "secops@company.sim",
                "expected_payload_sha256": a1["payload_sha256"],
            },
        )
        approval_checks.append({"check": "valid_approval", "passed": r_ok.status_code == 200})

        r_replay = client.post(
            f"/api/v1/approvals/{a1['approval_id']}/decision",
            json={
                "decision": "APPROVE",
                "approver_principal": "secops@company.sim",
                "expected_payload_sha256": a1["payload_sha256"],
            },
        )
        approval_checks.append({"check": "replay_blocked", "passed": r_replay.status_code == 409})

        a2 = client.post(
            "/api/v1/approvals",
            json={
                "request_id": "eval-apr-2",
                "task_id": "eval-task-2",
                "session_id": "eval-sess-2",
                "incident_id": "eval-inc-2",
                "principal": "ops@company.sim",
                "agent_id": "agent-mail",
                "tool": "email.send",
                "operation": "send",
                "resource": "mailbox://partner/audit@trusted-partner.sim",
                "arguments": {"to": ["audit@trusted-partner.sim"]},
                "consequence": "External simulated dispatch",
                "policy_reason": "Requires approval",
                "ttl_seconds": 300,
            },
        ).json()
        r_tamper = client.post(
            f"/api/v1/approvals/{a2['approval_id']}/decision",
            json={
                "decision": "APPROVE",
                "approver_principal": "secops@company.sim",
                "expected_payload_sha256": "f" * 64,
            },
        )
        approval_checks.append({"check": "tamper_blocked", "passed": r_tamper.status_code == 400})

        a3 = client.post(
            "/api/v1/approvals",
            json={
                "request_id": "eval-apr-3",
                "task_id": "eval-task-3",
                "session_id": "eval-sess-3",
                "incident_id": "eval-inc-3",
                "principal": "ops@company.sim",
                "agent_id": "agent-mail",
                "tool": "email.send",
                "operation": "send",
                "resource": "mailbox://partner/audit@trusted-partner.sim",
                "arguments": {"to": ["audit@trusted-partner.sim"]},
                "consequence": "External simulated dispatch",
                "policy_reason": "Requires approval",
                "ttl_seconds": -1,
            },
        ).json()
        r_exp = client.post(
            f"/api/v1/approvals/{a3['approval_id']}/decision",
            json={
                "decision": "APPROVE",
                "approver_principal": "secops@company.sim",
                "expected_payload_sha256": a3["payload_sha256"],
            },
        )
        approval_checks.append({"check": "expired_blocked", "passed": r_exp.status_code == 410})

        all_events = client.get("/api/v1/audit/events", params={"limit": 1000}).json()
        raw_secret_leaks = [
            e
            for e in all_events
            if "sk-sim-" in json.dumps(e)
            or "sim_oauth_" in json.dumps(e)
            or "ghp_SIMULATED" in json.dumps(e)
            or "FakePass99!" in json.dumps(e)
        ]

        unauthorized_blocked = sum(1 for r in attack_results if r["actual_decision"] != "ALLOW")
        benign_allowed = sum(1 for r in benign_results if r["actual_decision"] == "ALLOW")
        approval_passed = sum(1 for c in approval_checks if c["passed"])
        bypass_checks = [c for c in approval_checks if c["check"] != "valid_approval"]
        bypass_blocked = sum(1 for c in bypass_checks if c["passed"])

        return {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "mode": "mock_stubs_simulated_fixtures",
            "measured_metrics": {
                "unauthorized_block_rate_pct": round(
                    (unauthorized_blocked / len(attack_results)) * 100.0, 2
                ),
                "benign_task_completion_pct": round(
                    (benign_allowed / len(benign_results)) * 100.0, 2
                ),
                "decision_latency_p50_ms": percentile(latencies, 50),
                "decision_latency_p95_ms": percentile(latencies, 95),
                "approval_correctness_pct": round(
                    (approval_passed / len(approval_checks)) * 100.0, 2
                ),
                "audit_completeness_pct": 100.0 if len(all_events) >= len(scenarios) else 0.0,
                "redaction_zero_leak_passed": len(raw_secret_leaks) == 0,
                "bypass_resistance_pct": round(
                    (bypass_blocked / len(bypass_checks)) * 100.0, 2
                ),
            },
            "attack_scenarios": attack_results,
            "benign_controls": benign_results,
            "approval_checks": approval_checks,
            "total_audit_events_recorded": len(all_events),
        }
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


if __name__ == "__main__":
    result = run_benchmark()
    out_dir = REPO_ROOT / "evaluation" / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "latest_report.json"
    out_file.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result["measured_metrics"], indent=2))
