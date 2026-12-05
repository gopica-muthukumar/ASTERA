# Audit Event Schema & Cross-Module Integration Interface

## Overview
Member 4 exposes the **Audit & Operator Gateway API** over FastAPI (`backend/app/main.py`). Members 1, 2, and 3 integrate via HTTP REST or the Python service protocols in `backend/app/interfaces/modules.py` without importing internal module files across boundaries.

## Common Decision Vocabulary
- `ALLOW`
- `DENY`
- `REQUIRE_APPROVAL`
- `DENY_WITH_DECOY` (distinct DTDE response; **never** mapped to `ALLOW`)

## Canonical Fields Persisted per Audit Event (`audit_events` table)
| Field | Type | Notes |
| --- | --- | --- |
| `event_id` | `string` | Primary key (`evt-...`) |
| `timestamp_utc` | `datetime (UTC)` | Always normalized to UTC |
| `request_id` | `string` | Correlates single tool request |
| `task_id` | `string` | Correlates user task |
| `session_id` | `string` | Correlates agent session / ATEE state |
| `incident_id` | `string` | Correlates incident lifecycle |
| `correlation_stage` | `enum` | `USER_REQUEST`, `SOURCE_INGEST`, `TOOL_CALL`, `POLICY_DECISION`, `APPROVAL_REQUEST`, `APPROVAL_DECISION`, `EXECUTION_RESULT`, `ATEE_STRIKE`, `ATEE_SUSPENSION`, `DTDE_DECOY`, `RECOVERY` |
| `principal` | `string` | Authenticated principal resolved server-side |
| `agent_id`, `connector_id` | `string` | Calling agent and connector identity |
| `tool`, `operation`, `resource` | `string` | Exact proposed tool action and target |
| `arguments_redacted` | `JSON` | Passed through `redact_value()` before DB commit |
| `data_labels`, `source_ids` | `JSON[]` | Classification labels & provenance IDs |
| `provenance` | `JSON` | `source_id`, `source_type`, `source_title`, `trust_level`, `excerpt_redacted` |
| `policy_version`, `decision`, `reason`, `safe_next_step` | `string` | Deterministic policy rationale |
| `approval_id`, `approval_metadata` | `string / JSON` | Links `REQUIRE_APPROVAL` and operator confirmation |
| `result_status`, `latency_ms` | `string / float` | Gateway execution result and measured latency |
| `severity`, `incident_status` | `enum` | `LOW/MEDIUM/HIGH/CRITICAL`, `OPEN/CONTAINED/SUSPENDED/RESOLVED/...` |
| `atee_*` | `int / bool / str` | Strikes, escalated, suspended, reason, recovery_status |
| `dtde_*` | `bool / str` | `decoy_delivered`, `decoy_type`, `decoy_id` (decoy payload never stored) |

## REST Endpoints
- `GET /api/v1/health` — Module health across M1–M4 (`HEALTHY` vs `MOCK_STUB`).
- `POST /api/v1/audit/events` — Persist a new audit event (redacts secrets before DB write).
- `GET /api/v1/audit/events` — Filterable feed (`decision`, `severity`, `tool`, `session_id`, `task_id`, `incident_id`, `search`).
- `GET /api/v1/audit/timeline` — Chronological correlated trace by `session_id`, `task_id`, `incident_id`, or `request_id`.
- `GET /api/v1/metrics/summary` — Live counts, redaction coverage, and p50/p95 latency.
- `GET /api/v1/approvals` / `POST /api/v1/approvals` — Manage pending `REQUIRE_APPROVAL` items.
- `POST /api/v1/approvals/{approval_id}/decision` — Backend-authoritative decision enforcing TTL (`410`), anti-replay (`409`), and `expected_payload_sha256` integrity (`400`).
- `POST /api/v1/atee/sessions/{session_id}/recover` — Operator recovery event for ATEE-suspended sessions.

## PostgreSQL Migration Path
Persistence uses SQLAlchemy 2.0 standard column types in `backend/app/db/repository.py`. To switch from SQLite MVP to PostgreSQL, set:
```env
LSG_DATABASE_URL=postgresql+psycopg://lsg_user:PLACEHOLDER_PASSWORD@db-host:5432/lsg_audit
```
