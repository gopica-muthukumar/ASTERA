# Live Security Guard — Member 03 (ATEE + DTDE + Agent Kill Switch & Recovery)

Independent incident-response module for **LIVE SECURITY GUARD FOR AI ASSISTANTS & TOOLS**, assigned to **Member 03** on branch `feature/member-3-atee-dtde-killswitch`.

This module extends—never replaces or weakens—the runtime gateway (Member 1) by correlating repeated suspicious tool activity, serving isolated nonfunctional synthetic decoys when explicitly permitted by policy, enforcing external out-of-model kill-switch suspension on Strike 2, and supporting human-reviewed least-privilege recovery.

---

## Core Architecture & Responsibilities

### 1. ATEE (Adaptive Threat & Escalation Engine)
- **Incident State (`workflow_id`, `session_id`, `incident_id`):** Persists UTC `first_incident_at`, `strike_count`, `monitoring_phase`, `workflow_status`, redacted `last_related_event`, and `evidence_refs` in SQLite (structured cleanly for PostgreSQL migration).
- **Strike 1 & Intensive Monitoring:** On the first suspicious attempt (`T=0`), records Strike 1 (`INTENSIVE_5M`) while safe authorized work may continue, and runs an asyncio background monitoring worker every **10 seconds** for **5 minutes** (configurable via environment variables/settings).
- **Correlation & Strike 2 Suspension:** Correlates repeated target attempts, normalized path variants, alternate-tool/connector pivots (e.g., `file.read` → `database.query` / `email.send`), and denial-bypass signals. A second related suspicious attempt triggers **forced session suspension**.
- **Extended Tracking (>20 Minutes):** Transitions to `EXTENDED_20M` (5m–20m) and `EXTENDED_POST_20M` (>20m) and **continues tracking until explicit natural workflow completion**—never resetting on timer expiration, agent pause, or tool switches.

### Incident Lifecycle Sequence
```text
T=0 Suspicious Attempt (Gateway DENY)
  │
  ├─► Strike 1 recorded (INTENSIVE_5M)
  ├─► Background worker ticks every 10s (configurable)
  ├─► Safe authorized actions may continue
  │
  ├──► [T >= 5m, no Strike 2] ──► EXTENDED_20M
  │       │
  │       ├──► [T >= 20m, workflow still active] ──► EXTENDED_POST_20M (continues tracking)
  │       │
  │       └──► [Explicit natural completion] ──► COMPLETED (closed_at recorded)
  │
  └──► [2nd correlated suspicious attempt]
          │
          ▼
     Strike 2 recorded ─► External Kill Switch triggered (SUSPENDED)
          │
          ├─► Further steps stopped, queued/future actions rejected, capabilities revoked
          ├─► Tracking continues until recovery / natural completion
          └─► Authorized human review ─► Clean context + least-privilege (RECOVERED, history preserved)
```

### 2. DTDE (Deceptive Synthetic Decoy Delivery Engine — Fake-File Delivery Only)
- **Gateway-First Gate:** Runs **only after** Member 1's gateway has returned `DENY` on the real protected resource and configured policy explicitly permits decoy delivery; otherwise returns plain `DENY`. Never retries the original read and never returns `ALLOW`.
- **Isolated Decoy Store:** Serves strictly static, nonfunctional synthetic templates:
  - `fake_env` (`.env` template)
  - `fake_credentials_json` (synthetic JSON credentials)
  - `fictional_confidential_doc` (fictional confidential text document)
- **Distinct Contract:** Returns `DENY_WITH_DECOY` (`authorizes_real_resource=false`, `retry_original_allowed=false`) with `decoy_id`, `decoy_version`, SHA-256 digest, and UTC delivery metadata.
- **Zero Tracking:** No IP tracking, callbacks, webhooks, hidden tracking code, attacker-identification mechanism, or telemetry beacons.

### Decoy-Delivery Sequence
```text
Agent tool call (e.g., file.read ".env")
  │
  ▼
Member 1 Gateway checks policy ──► Denies real ".env" (Decision: DENY)
  │
  ▼
Member 3 ATEE records Strike 1 & starts 10s monitoring
  │
  ▼
Member 3 DTDE checks:
  1. Did gateway return DENY? (Yes)
  2. Does policy permit decoy? (Yes -> DENY_WITH_DECOY | No -> DENY)
  │
  ▼
Returns separate synthetic decoy from DecoyStore (never touches real file)
Records decoy_id, decoy_version, content_sha256, and UTC delivered_at
```

### 3. Agent Kill Switch & Recovery
- **Out-of-Model Enforcement:** `KillSwitchManager` stops agent step scheduling, rejects queued and future tool actions, revokes session-scoped capabilities, and cancels in-flight work via `SessionLifecycleHook` (Member 2 interface).
- **Human-Reviewed Recovery:** `RecoveryManager` verifies server-side authorized human reviewers (`LSG_RECOVERY_AUTHORIZED_REVIEWERS`), enforces `review_approved=True`, validates least-privilege scopes (`file.read`, `read:public`), initializes a clean context, and **preserves all prior strikes, evidence references, and audit logs**.

---

## Project Structure

```text
live-security-guard-member3/
├── .env.example
├── .gitignore
├── README.md
├── pyproject.toml
├── requirements.txt
├── demo.py
├── src/member3_incident_response/
│   ├── app.py                  # FastAPI application & lifespan worker
│   ├── config.py               # Configurable timings (10s / 5m / 20m) & policy flags
│   ├── schemas.py              # Canonical ActionEnvelope, Decision, ATEE/DTDE/Recovery models
│   ├── redaction.py            # UTC helpers & secret/PII redaction before persistence/return
│   ├── storage.py              # SQLite persistence repository (PostgreSQL-ready)
│   ├── service.py              # High-level orchestration facade
│   ├── api/routes.py           # FastAPI endpoints
│   ├── atee/                   # Correlator, incident tracker, background scheduler
│   ├── dtde/                   # Isolated decoy store & DENY_WITH_DECOY engine
│   ├── killswitch/             # External kill switch & authorized recovery manager
│   └── mocks/                  # Replaceable stubs for Members 1, 2, and 4
└── tests/
    ├── conftest.py
    ├── test_atee_lifecycle.py
    ├── test_atee_correlation.py
    ├── test_dtde.py
    ├── test_killswitch_recovery.py
    └── test_api_and_redaction.py
```

---

## Exposed Interfaces & Endpoints

| Method | Endpoint | Purpose | Consumer |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Service and background worker status | Ops / All |
| `POST` | `/api/v1/incidents/events` | Ingest gateway detection, run ATEE + optional DTDE | Member 1 |
| `POST` | `/api/v1/dtde/evaluate` | Evaluate post-denial synthetic decoy delivery | Member 1 |
| `POST` | `/api/v1/sessions/{session_id}/check-action` | Preflight kill-switch & least-privilege check | Member 1 / 2 |
| `GET` | `/api/v1/sessions/{session_id}/status` | Inspect suspension & capability revocation state | Member 2 / 4 |
| `POST` | `/api/v1/sessions/{session_id}/suspend` | Trigger explicit out-of-model suspension | Member 1 / 2 |
| `POST` | `/api/v1/sessions/{session_id}/lifecycle` | Report pause / active / explicit natural completion | Member 2 |
| `GET` | `/api/v1/incidents` | List incidents (filter by `session_id`, `workflow_id`, `active_only`) | Member 4 |
| `GET` | `/api/v1/incidents/{incident_id}` | Retrieve incident details | Member 4 |
| `GET` | `/api/v1/incidents/{incident_id}/events` | Retrieve redacted audit trail events | Member 4 |
| `GET` | `/api/v1/sessions/{session_id}/decoys` | Retrieve decoy delivery metadata | Member 4 |
| `POST` | `/api/v1/incidents/{incident_id}/recover` | Authorized human-reviewed clean-context recovery | Member 4 / Admin |

---

## Setup, Run & Test Commands (Windows PowerShell)

### 1. Create virtual environment & install dependencies
```powershell
python -m venv --system-site-packages .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure placeholder environment variables
```powershell
Copy-Item .env.example .env
# Edit .env locally if needed (never commit .env to Git)
```

### 3. Run automated tests
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### 4. Run the end-to-end mock walkthrough
```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe demo.py
```

### 5. Start the FastAPI server
```powershell
$env:PYTHONPATH = "src"
.\.venv\Scripts\python.exe -m uvicorn member3_incident_response.app:app --reload --port 8003
```

---

## Known Limitations & Stub Boundaries
- **Team Integration Stubs:** `src/member3_incident_response/mocks/` provides clearly marked local stubs (`MockGatewayStub` for Member 1, `MockOrchestratorStub` for Member 2, and `MockDashboardConsumer` for Member 4) until the corresponding PRs are merged.
- **SQLite MVP:** Persistence uses SQLite with a repository boundary (`IncidentRepository`) and standard parameterized SQL so PostgreSQL can be adopted in a follow-up PR without changing ATEE/DTDE/KillSwitch logic.
- **Single-Process Worker:** `ATEEMonitorScheduler` runs as an in-process `asyncio` task; multi-replica deployments should move periodic ticks to a shared distributed worker or leader lock.
