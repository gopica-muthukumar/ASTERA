# Live Security Guard — AI Action Security Gateway

**Live Security Guard** is a unified, zero-trust runtime security gateway sitting between AI agents and external tools. Every model-proposed action is routed through server-side authentication, strict canonical schema validation, a deterministic 7-dimension policy engine, adaptive threat correlation & synthetic decoy deception (ATEE/DTDE + external kill switch), controlled tool adapters, one-time action-bound human approvals, and a live Next.js SecOps console.

---

## 1. Unified Architecture Overview

```text
User / Next.js Console (http://127.0.0.1:3000)
   │  Bearer Session Token (PBKDF2-HMAC-SHA256 Auth + RBAC + Tenant Isolation)
   ▼
Unified FastAPI Backend (http://127.0.0.1:8000)
   ├── Member 2: AgentOrchestrator + ProvenanceTracker + ThreatDetector
   │      • Isolates retrieved data inside <UNTRUSTED_DATA> boundaries
   │      • Emits advisory RiskSignals (never self-authorizes)
   │      • Translates proposals via InProcessGatewayClient -> Member 1
   │      • Implements Member 3 SessionLifecycleHook (stop/revoke/restore)
   ├── Member 1: SecurityGatewayService + 7-Dim DeterministicPolicyEngine + Broker
   │      • Evaluates WHO, WHAT, WHERE, WHY, HOW_MUCH, CONTEXT, APPROVAL
   │      • Returns strictly ALLOW | DENY | REQUIRE_APPROVAL
   │      • Executes only via ControlledExecutionBroker (sandboxed file, email, DB, git)
   ├── Member 3: IncidentResponseService (ATEE + DTDE + Kill Switch & Recovery)
   │      • Preflight kill-switch & least-privilege enforcement before every action
   │      • Strike 1 -> INTENSIVE_5M monitoring + optional DTDE fake-file decoy (DENY_WITH_DECOY)
   │      • Strike 2 -> Forced out-of-model Kill Switch suspension across tasks in session
   │      • Authorized REVIEWER/ADMIN recovery -> clean context + preserved strike history
   └── Member 4: Unified /api/v1 Audit Trail, Approval Inbox & 10-Scenario Evaluation
          • Shares authoritative SQLAlchemy DB (lsg_unified.db)
          • Enforces SHA-256 payload binding, TTL expiry, anti-replay, and pre-DB redaction
```

---

## 2. Module Responsibilities

| Module | Path | Responsibility |
| --- | --- | --- |
| **Shared Contracts** | `contracts/` | Canonical `ActionEnvelope`, `Decision` (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`, `DENY_WITH_DECOY`), `RiskSignal`, and unified `redaction.py`. |
| **Member 1** | `backend_gateway/` | Authoritative FastAPI server, PBKDF2-HMAC-SHA256 auth & Bearer sessions, RBAC, 7-dimension deterministic policy engine, one-time approval digest verification, controlled execution broker, and unified `/api/v1` router (`unified_v1.py`). |
| **Member 2** | `agent_module/` | `AgentOrchestrator`, `GatewayToolSuite`, `ProvenanceTracker`, deterministic `ThreatDetector`, `InProcessGatewayClient` / `HttpGatewayClient`, `SessionLifecycleHook` enforcement, and `agent_tasks` pause/resume persistence. |
| **Member 3** | `member3-atee-dtde-killswitch/` | `ATEETracker` (Strike 1/2, `INTENSIVE_5M`, `EXTENDED_20M`, `EXTENDED_POST_20M`), `ATEEMonitorScheduler` (10s background worker), `DTDEEngine` & isolated static `DecoyStore`, `KillSwitchManager`, and `RecoveryManager`. |
| **Member 4** | `member4-dashboard-audit-testing/` | Next.js 15 + React 19 + Tailwind v4 Operator Console (`frontend/`) with login/logout, Agent Console, Security Feed, Warning Drawer, Approval Inbox, Correlated Timeline, and 8+2 Attack/Benign Scenario Runner. |

---

## 3. Shared Integration Contracts

- **Canonical Action Request (`CanonicalActionRequest`):** Strict Pydantic v2 model with `extra="forbid"`, rejecting privilege-spoofing keys (`role`, `is_admin`, `bypass_policy`, `auto_approve`, etc.) and null bytes. Member 2's `ActionEnvelope.to_canonical_gateway_payload()` normalizes `file.read`/`email.send`/`database.query` into Member 1's canonical `(tool, operation, arguments, provenance)` schema.
- **Decision Vocabulary:** Policy Engine strictly returns `ALLOW`, `DENY`, or `REQUIRE_APPROVAL`. On `DENY` for eligible credential/file/DB probes when DTDE is enabled, Member 3's `DTDEEngine` returns `DENY_WITH_DECOY` (`authorizes_real_resource=false`, `retry_original_allowed=false`) with synthetic static decoy metadata.
- **One-Time Action-Bound Approvals:** SHA-256 digest over `(principal, task_id, tool, operation, resource, arguments)` prevents confused-deputy tampering, enforced atomically via `used_at IS NULL AND status = 'APPROVED'`.

---

## 4. Database Architecture

One unified SQLite database (`lsg_unified.db` by default, configurable via `DATABASE_URL` for PostgreSQL) stores all module state:
- `principal_accounts`, `auth_sessions` — User/agent credentials (salted PBKDF2 hashes) and SHA-256 session token hashes.
- `tasks` — Scoped tasks (`owner_principal`, `tenant_id`, `allowed_tools`, `allowed_resources`).
- `policy_rules` — Baseline immutable security rules + admin custom rules.
- `approval_requests` — Authoritative one-time action-bound approvals (`tenant_id`, `session_id`, `incident_id`, `action_digest`, `expires_at`, `used_at`).
- `security_events` — Unified redacted security & audit records (with `atee_json`, `dtde_json`, `latency_ms`, `correlation_stage`).
- `agent_tasks` — Member 2 pause/resume state.
- `incidents`, `incident_events`, `session_states`, `decoy_deliveries` — Member 3 ATEE/DTDE/kill-switch persistence (never storing real secrets or raw decoy payloads in audit logs).

---

## 5. Authentication, Roles & Synthetic Demo Accounts

All protected endpoints require `Authorization: Bearer <token>` from `POST /api/auth/login` (and support revocation via `POST /api/auth/logout`). Demo seeding runs only when `SEED_DEMO_DATA=true` and `APP_ENV!=production`:

| Principal | Password (Synthetic Demo) | Role | Tenant | Capabilities |
| --- | --- | --- | --- | --- |
| `demo_reviewer` | `ReviewerDemo!Pass2026` | `REVIEWER` | `tenant_alpha` | Inspect tenant audit feed, approve/reject inbox items, recover ATEE sessions |
| `demo_agent` | `AgentDemo!Pass2026` | `AGENT` | `tenant_alpha` | Run Agent Console tasks & propose actions (`file.read`, `email`, `database`, `git`) |
| `demo_user` | `UserDemo!Pass2026` | `USER` | `tenant_alpha` | Standard user (cannot approve requests, recover sessions, or modify policies) |
| `demo_admin` | `AdminDemo!Pass2026` | `ADMIN` | `tenant_alpha` | Full tenant admin + custom policy creation + reviewer/recovery permissions |
| `tenant_beta_user` | `BetaDemo!Pass2026` | `USER` | `tenant_beta` | Isolated Tenant Beta user (cannot access Tenant Alpha data) |

---

## 6. Policy Engine, Approvals, Audit & Member 3 Deception Workflows

- **7-Dimension Policy Engine (`DeterministicPolicyEngine`):** Evaluates `WHO` (identity & RBAC), `WHAT` (tool & operation), `WHERE` (realpath-contained `approved/` workspace, email domain rules, approved SQL views), `WHY` (active task ownership & tenant scope), `HOW_MUCH` (max bytes/rows/recipients), `CONTEXT` (untrusted provenance, `CRITICAL` risk signals, admin rules), and `APPROVAL`.
- **Approval Workflow:** External non-unauthorized emails trigger `REQUIRE_APPROVAL`. Only `REVIEWER`/`ADMIN` in the same tenant can approve via `POST /api/v1/approvals/{id}/decision` (or `/api/approvals/{id}/decide`), which verifies `expected_payload_sha256`, TTL, and atomic `PENDING` transition, then revalidates policy + Member 3 kill switch and executes via `ControlledExecutionBroker`.
- **Member 3 ATEE/DTDE & Kill Switch:** Strike 1 (`DENY`) initiates `INTENSIVE_5M` monitoring and serves static synthetic decoys (`fake_env`, `fake_credentials_json`, `fictional_confidential_doc`) when decoy policy permits. Strike 2 on the same `session_id` (even across tasks or tool pivots) triggers forced out-of-model suspension via `KillSwitchManager` + `AgentOrchestrator.stop_scheduling()`. Recovery requires `REVIEWER`/`ADMIN` authorization and restores least-privilege `file.read` scope while preserving all prior strikes.

---

## 7. Key API Endpoints (`http://127.0.0.1:8000`)

- **Auth:** `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout`, `GET /api/health`
- **Gateway (Member 1):** `POST /api/tasks`, `POST /api/agent/propose`, `POST /api/gateway/evaluate`, `POST /api/gateway/execute`, `GET/POST /api/policies`, `GET /api/approvals`, `POST /api/approvals/{id}/decide`, `GET /api/security-events`
- **Unified v1 (Members 2–4):** `GET /api/v1/health`, `POST /api/v1/agent/run`, `GET /api/v1/agent/tasks/{task_id}`, `POST /api/v1/agent/tasks/{task_id}/resume`, `POST /api/v1/threat/scan`, `GET/POST /api/v1/audit/events`, `GET /api/v1/audit/timeline`, `GET /api/v1/metrics/summary`, `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}/decision`, `GET /api/v1/incidents`, `POST /api/v1/atee/sessions/{session_id}/recover`, `GET /api/v1/scenarios`, `POST /api/v1/scenarios/{scenario_id}/run`
- **Interactive OpenAPI Docs (dev mode):** `http://127.0.0.1:8000/docs`

---

## 8. Windows Installation & Startup

### Quick Start (PowerShell)
```powershell
.\start_app.ps1
```

### Manual Step-by-Step Setup (PowerShell)
```powershell
# 1. Python environment & dependencies
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env

# 2. Initialize unified SQLite database
$env:PYTHONPATH = "$PWD;$PWD\backend_gateway;$PWD\member3-atee-dtde-killswitch\src"
.\.venv\Scripts\python.exe -c "from backend.app.database import init_db, SessionLocal; from backend.app.main import initialize_application_state; init_db(); db = SessionLocal(); initialize_application_state(db); db.close()"

# 3. Start unified FastAPI backend (port 8000)
Push-Location backend_gateway
..\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
Pop-Location

# 4. In a second terminal, install & start Next.js frontend (port 3000)
Push-Location member4-dashboard-audit-testing\frontend
npm install
npm run dev -- --port 3000
Pop-Location
```

**Local URLs:**
- Operator & Agent UI: `http://127.0.0.1:3000`
- Unified Backend API: `http://127.0.0.1:8000`
- OpenAPI Swagger UI (non-production): `http://127.0.0.1:8000/docs`

---

## 9. External Connector Configuration

- **Email (`EMAIL_MODE`):** Defaults to `simulated` (`simulated: true, delivery_status: "SIMULATED_SENT"`). To use a real SMTP relay, set `EMAIL_MODE=smtp`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, and `SMTP_FROM` in `.env` (never committed).
- **LLM Planner (`PLANNER_MODE`):** Defaults to `deterministic` for offline verification. Set `PLANNER_MODE=openai_compatible`, `LLM_BASE_URL`, `LLM_MODEL`, and `LLM_API_KEY` to connect a real OpenAI-compatible model endpoint; the gateway still enforces all deterministic policies regardless of planner output.

---

## 10. Running Automated Tests

```powershell
# Root + Integrated End-to-End Tests (Members 1-4 live together)
.\.venv\Scripts\python.exe -m pytest tests -v

# Member 1 Backend & Gateway Unit/API Tests
Push-Location backend_gateway; ..\.venv\Scripts\python.exe -m pytest tests -v; Pop-Location

# Member 3 ATEE / DTDE / Kill-Switch Tests
Push-Location member3-atee-dtde-killswitch; $env:PYTHONPATH="src"; ..\.venv\Scripts\python.exe -m pytest tests -v; Remove-Item Env:PYTHONPATH; Pop-Location

# Member 4 Standalone Audit & Evaluation Tests
Push-Location member4-dashboard-audit-testing\backend; ..\..\.venv\Scripts\python.exe -m pytest tests -v; Pop-Location

# Frontend Production Build & Typecheck
Push-Location member4-dashboard-audit-testing\frontend; npm run build; Pop-Location
```

---

## 11. Known Limitations

- **SQLite Default:** Local demonstration defaults to `sqlite:///./lsg_unified.db`; production deployments should configure a PostgreSQL `DATABASE_URL` and add Alembic migrations.
- **External Services:** Outbound email and LLM planning run in honest local simulation/deterministic mode unless `EMAIL_MODE=smtp` / `PLANNER_MODE=openai_compatible` credentials are supplied in `.env`.
- **In-Memory Agent Pause/Cancel Handles:** Active `AgentOrchestrator` kill-switch state is enforced both in-memory and in `session_states` DB persistence; multi-worker horizontal scaling would require a shared Redis/DB event bus for live task cancellation.
