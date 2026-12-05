# Live Security Guard — Member 04 (Operator Dashboard, Audit Trail & Evaluation)

Operator-facing security dashboard, redacted audit persistence service, backend-enforced approval inbox, correlated lifecycle timeline, and automated 8-scenario evaluation suite for **Live Security Guard for AI Assistants & Tools**.

## UI Design System
- **Primary Background:** Cool Steel Grey (`#929DA7`)
- **Typography & Borders:** Midnight Coral (`#17191C`)
- **Interactive Options & Tactical Accents:** Vibrant Coral Orange (`#FF4B32`)

## Architecture & Module Boundaries
Member 4 strictly owns presentation, audit persistence/correlation, redaction, and evaluation:
- **Member 1 (Policy Engine):** `PolicyEngineProtocol` (`backend/app/interfaces/modules.py`)
- **Member 2 (Agent Workflow):** `AgentToolGatewayProtocol`
- **Member 3 (ATEE / DTDE):** `ATEEDTDEServiceProtocol`
- **Local Mock Stubs:** `backend/app/mocks/member_stubs.py` (clearly marked for replacement once Members 1–3 merge)

See [docs/AUDIT_INTERFACE.md](docs/AUDIT_INTERFACE.md) and [docs/EVALUATION_REPORT.md](docs/EVALUATION_REPORT.md) for full contracts and measured benchmark outputs.

---

## 1. Environment Setup (Placeholders Only)
Copy the example env files before running locally (never commit `.env` or `.env.local`):
```powershell
Copy-Item backend\.env.example backend\.env
Copy-Item frontend\.env.example frontend\.env.local
```

---

## 2. Backend Setup & Startup (FastAPI + SQLite / PostgreSQL-ready)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- API Docs (Swagger / OpenAPI): `http://127.0.0.1:8000/docs`
- Health Check: `http://127.0.0.1:8000/api/v1/health`

---

## 3. Frontend Setup & Startup (Next.js Dashboard)
```powershell
cd frontend
npm install
npm run dev
```
- Dashboard URL: `http://localhost:3000`
- Production check: `npm run build`

---

## 4. Running Automated Tests & Evaluation Suite
```powershell
# Run all 17 backend unit & integration tests (redaction, approvals, timelines, 8 attack scenarios + controls)
.\backend\.venv\Scripts\python.exe -m pytest backend\tests -v

# Run reproducible evaluation benchmark and update evaluation/results/latest_report.json
.\backend\.venv\Scripts\python.exe evaluation\run_evaluation.py
```

---

## 5. Demo Walkthrough
1. **Security Feed**: Inspect live/polled events, filter by `DENY_WITH_DECOY`, `DENY`, `REQUIRE_APPROVAL`, or `ALLOW`, and click any event to open the **Warning & Evidence Detail** drawer (shows exact tool/operation/resource, untrusted provenance, safe next step, and redacted arguments).
2. **ATEE / DTDE Visibility**: Observe strike counters (`1/3`, `2/3`, `3/3 SUSPENDED`) and `DTDE DECOY` indicators. Click **RECOVER SESSION** on `sess-alpha-01` to emit a live `RECOVERY` audit event.
3. **Approval Inbox**: Open the **Approval Inbox** tab to review pending `REQUIRE_APPROVAL` actions with live UTC TTL countdown, consequence, and SHA-256 integrity hash. Test both valid approval/rejection and the **Simulate Confused-Deputy Tamper** toggle to see backend `400` rejection.
4. **Audit Timeline**: Trace any `session_id` end-to-end from `SOURCE_INGEST` -> `POLICY_DECISION` -> `DTDE_DECOY` / `ATEE_SUSPENSION` -> `RECOVERY`.
5. **8 Attack Scenarios**: Run individual scenarios or click **RUN ALL SCENARIOS** to measure live block rate, benign completion, and gateway latency.
