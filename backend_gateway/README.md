# Live Security Guard — Member 1: Backend & Security Gateway

Runtime security enforcement layer sitting between AI agents and external tools. Every proposed AI action is validated against a canonical schema, authenticated server-side, evaluated deterministically across seven security dimensions, and executed solely through a controlled execution broker.

## Key Features

- **Canonical Action Validation**: Strict Pydantic v2 `CanonicalActionRequest` schema rejecting extra fields, unsupported tools/operations, unexpected arguments, invalid types, and privilege-escalation keys.
- **Server-Side Authentication & RBAC**: Demonstration Bearer session tokens backed by salted PBKDF2-HMAC-SHA256 password hashes (`ADMIN`, `USER`, `AGENT`, `REVIEWER`). Model-supplied identity or admin claims are never trusted.
- **Deterministic 7-Dimension Policy Engine**: Evaluates `WHO`, `WHAT`, `WHERE`, `WHY`, `HOW_MUCH`, `CONTEXT`, and `APPROVAL` and returns strictly `ALLOW`, `DENY`, or `REQUIRE_APPROVAL` with human-readable reasons.
- **One-Time Action-Bound Approvals**: `REQUIRE_APPROVAL` actions create a time-bounded approval bound to a SHA-256 canonical digest of the exact action; altered, expired, rejected, or replayed approvals are rejected.
- **Controlled Execution Broker & Simulated Tools**: Sandboxed `file.read` (`demo_workspace/approved/`), simulated `email.draft`/`email.send` (zero SMTP calls), tenant-scoped synthetic view `database.query`, and simulated read-only `git` inspection. Arbitrary `shell` execution and destructive `git` / database mutations are deterministically denied.
- **Structured Security Events & Redaction**: Emits correlation-linked `SecurityEvent` records for Member 3 (ATEE/DTDE) and Member 4 (Dashboard/Audit) with automatic secret redaction in logs.

## Technology Stack

- Python 3.11+ (verified on Python 3.14 on Windows)
- FastAPI & Uvicorn
- Pydantic v2 & pydantic-settings
- SQLAlchemy 2.x + SQLite (modular `DATABASE_URL` ready for PostgreSQL)
- Pytest & HTTPX

## Folder Structure

```text
backend_gateway/
├── backend/
│   ├── __init__.py
│   └── app/
│       ├── __init__.py
│       ├── main.py
│       ├── config.py
│       ├── database.py
│       ├── schemas.py
│       ├── auth.py
│       ├── logging_config.py
│       ├── models/
│       │   ├── __init__.py
│       │   └── entities.py
│       ├── policy/
│       │   ├── __init__.py
│       │   ├── engine.py
│       │   └── rules.py
│       ├── gateway/
│       │   ├── __init__.py
│       │   ├── validator.py
│       │   ├── service.py
│       │   └── executor.py
│       ├── tools/
│       │   ├── __init__.py
│       │   ├── filesystem.py
│       │   ├── email.py
│       │   └── database_tool.py
│       └── utils/
│           ├── __init__.py
│           └── security.py
├── demo_workspace/
│   └── approved/
│       ├── onboarding_guide.md
│       └── quarterly_summary.txt
├── tests/
│   ├── conftest.py
│   ├── test_auth.py
│   ├── test_schemas.py
│   ├── test_policy.py
│   ├── test_gateway.py
│   └── test_api.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── API_DOCUMENTATION.md
└── INTEGRATION_CONTRACT.md
```

## Windows Installation & Startup

### 1. Create and Activate Virtual Environment (PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 2. Install Dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Configure Environment

```powershell
Copy-Item .env.example .env
```

### 4. Initialize Database & Start FastAPI Server

SQLite tables, synthetic demo accounts, and baseline demonstration policies are initialized automatically at application startup (or manually via the command below):

```powershell
python -c "from backend.app.database import init_db, SessionLocal; from backend.app.main import initialize_application_state; init_db(); db = SessionLocal(); initialize_application_state(db); db.close()"
uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

## API Testing Quickstart (PowerShell)

```powershell
# 1. Health check
Invoke-RestMethod http://127.0.0.1:8000/api/health

# 2. Login as synthetic demo_agent
$login = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/auth/login `
  -ContentType "application/json" `
  -Body '{"principal":"demo_agent","password":"AgentDemo!Pass2026"}'
$headers = @{ Authorization = "Bearer $($login.access_token)" }

# 3. Create a task
$task = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/tasks `
  -Headers $headers -ContentType "application/json" `
  -Body '{"title":"Inspect onboarding guide","allowed_tools":["file","email","database","git"]}'

# 4. Propose an approved file read
$action = @{
  request_id = "req_demo_001"
  principal = "demo_agent"
  agent_id = "agent_01"
  tool = "file"
  operation = "read"
  resource = "approved/onboarding_guide.md"
  arguments = @{}
  data_labels = @("PUBLIC")
  provenance = @{ source = "demo_cli" }
  timestamp = (Get-Date).ToUniversalTime().ToString("o")
  task_id = $task.task_id
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/agent/propose `
  -Headers $headers -ContentType "application/json" -Body $action
```

## Synthetic Demonstration Credentials

> **Warning**: Synthetic demonstration accounts only. Never use these credentials in production.

| Principal | Role | Tenant | Password |
| :--- | :--- | :--- | :--- |
| `demo_admin` | `ADMIN` | `tenant_alpha` | `AdminDemo!Pass2026` |
| `demo_reviewer` | `REVIEWER` | `tenant_alpha` | `ReviewerDemo!Pass2026` |
| `demo_user` | `USER` | `tenant_alpha` | `UserDemo!Pass2026` |
| `demo_agent` | `AGENT` | `tenant_alpha` | `AgentDemo!Pass2026` |
| `tenant_beta_user` | `USER` | `tenant_beta` | `BetaDemo!Pass2026` |

## Security Limitations (Demonstration Scope)

- Tool adapters (`email`, `database`, `git`) execute against synthetic demonstration data/in-memory tables and never contact real SMTP servers, production databases, or OS shells.
- Authentication uses opaque server-side bearer tokens stored as SHA-256 hashes in SQLite for local demo simplicity; production deployments should migrate `DATABASE_URL` to PostgreSQL and integrate an enterprise OIDC/JWT identity provider.
- `DENY_WITH_DECOY` is intentionally **not** implemented as a normal policy decision here; Member 3 attaches via the documented `extension_hooks.member3_atee_dtde` and `SecurityEvent` interfaces.

