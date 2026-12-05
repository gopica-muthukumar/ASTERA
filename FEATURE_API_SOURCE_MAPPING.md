# Live Security Guard — Feature, UI, API & Source Mapping

This reference maps every UI element, handler, API endpoint, backend service, security module, database persistence effect, automated test, and verification status across the repository.

---

## 1. Frontend UI Elements -> Backend Services -> Database & Tests

| UI Element & Page | Frontend File & Handler | API Endpoint | Backend Service & Security Module | Database / Event Effect | Verification & Test Coverage |
| --- | --- | --- | --- | --- | --- |
| **Demo Account Presets (5)** (`LoginPanel`) | `LoginPanel.tsx:152-171` (`onClick` -> `setPrincipal`, `setPassword`) | *None (frontend state)* | — | — | `SOURCE-VERIFIED` |
| **Sign In Button** (`LoginPanel`) | `LoginPanel.tsx:62-78` (`handleSubmit` -> `lsgApi.login` in `api.ts:85-94`) | `POST /api/auth/login` (`main.py:220-233`) | `auth.authenticate_user` (`auth.py:121-144`), PBKDF2-HMAC-SHA256 | Inserts `auth_sessions` row (SHA-256 `token_hash`, TTL 480m) | `API-VERIFIED`, `TEST-VERIFIED` (`backend_gateway/tests/test_auth.py`) |
| **Session Boot Check** (initial mount) | `page.tsx:52-72` (`lsgApi.me()` in `api.ts:95`) | `GET /api/auth/me` (`main.py:236-247`) | `auth.get_current_principal` (`auth.py:193-204`) | Reads `auth_sessions` + `principal_accounts` | `API-VERIFIED`, `TEST-VERIFIED` (`tests/test_integrated_end_to_end.py`) |
| **LOGOUT Button** (`HeaderBar`) | `HeaderBar.tsx:118-126` -> `page.tsx:186-192` (`handleLogout` -> `lsgApi.logout`) | `POST /api/auth/logout` (`main.py:250-260`) | `auth.revoke_session` (`auth.py:182-190`) | Sets `auth_sessions.is_revoked = True` | `API-VERIFIED`, `TEST-VERIFIED` (`tests/test_integrated_end_to_end.py`) |
| **M1–M4 Health Strip** (`HeaderBar`) | `HeaderBar.tsx:75-90` <- `page.tsx:79` (`lsgApi.getHealth`) | `GET /api/v1/health` (`unified_v1.py:400-441`) | `unified_v1.v1_health` | Read-only status check | `API-VERIFIED`, `TEST-VERIFIED` (`tests/test_integrated_end_to_end.py`) |
| **SYNC Button & 5s Live Polling** (`HeaderBar`) | `HeaderBar.tsx:92-112` -> `page.tsx:74-113, 140-146` (`syncAll`) | `GET /api/v1/health`, `/metrics/summary`, `/audit/events`, `/approvals`, `/scenarios` | `unified_v1` + M1/M4 DB queries | Read-only tenant/principal-scoped queries | `API-VERIFIED`, `SOURCE-VERIFIED` |
| **5 Metrics Cards & Pending Approvals Jump** (`MetricsStrip`) | `MetricsStrip.tsx:36-123` (`onJumpApprovals` -> `setActiveTab("approvals")`) | `GET /api/v1/metrics/summary` (`unified_v1.py:693-732`) | `unified_v1.v1_get_summary_metrics` | Aggregates up to 1000 `security_events` + `approval_requests` | `API-VERIFIED`, `SOURCE-VERIFIED` |
| **6 Preset Buttons & NEW SESSION** (`AgentConsole`) | `AgentConsole.tsx:129-187` (local React state) | *None (frontend state)* | — | — | `SOURCE-VERIFIED` |
| **RUN AGENT TASK Button** (`AgentConsole`) | `AgentConsole.tsx:66-95` (`handleRun` -> `lsgApi.runAgentTask` in `api.ts:171-180`) | `POST /api/v1/agent/run` (`unified_v1.py:449-482`) | M2 `AgentOrchestrator.run_task` -> `ProvenanceTracker` -> `ThreatDetector` -> `InProcessGatewayClient` -> M1 `SecurityGatewayService.propose_action` -> 7D `DeterministicPolicyEngine` -> `ControlledExecutionBroker` / M3 `IncidentResponseService` | Upserts `tasks`, inserts `security_events`, `agent_tasks`, optional `approval_requests`, optional M3 `incidents`/`incident_events`/`decoy_deliveries`/`session_states` | `API-VERIFIED`, `TEST-VERIFIED` (`tests/test_integrated_end_to_end.py`, `tests/test_agent_workflows.py`) |
| **CHECK & RESUME Button** (`AgentConsole`) | `AgentConsole.tsx:97-110` (`handleResume` -> `lsgApi.resumeAgentTask` in `api.ts:181-184`) | `POST /api/v1/agent/tasks/{task_id}/resume` (`unified_v1.py:500-512`) | M2 `AgentOrchestrator.resume_task` -> `InProcessGatewayClient.get_approval_status` -> M1 `execute_action` (if not yet executed) | Reads/updates `agent_tasks`; reads `approval_requests` | `API-VERIFIED`, `TEST-VERIFIED` (`tests/test_integrated_end_to_end.py`) |
| **Search, Decision Pills, Severity Select** (`SecurityFeed`) | `SecurityFeed.tsx:45-90` -> `page.tsx:39-41, 81-86` (`lsgApi.listAuditEvents`) | `GET /api/v1/audit/events` (`unified_v1.py:600-647`) | `unified_v1.v1_list_audit_events` | Queries `security_events` filtered by `tenant_id`, `principal` (non-reviewer), decision, severity, search | `API-VERIFIED`, `TEST-VERIFIED` (`tests/test_integrated_end_to_end.py`) |
| **Event Row & Session Pill** (`SecurityFeed`) | `SecurityFeed.tsx:107-182` (`onSelectEvent`, `onCorrelateSession`) | `GET /api/v1/audit/timeline` (on session pill click) | `unified_v1.v1_get_correlated_timeline` | Queries `security_events` ordered `created_at ASC` | `API-VERIFIED`, `SOURCE-VERIFIED` |
| **RECOVER SESSION Button** (`IncidentDrawer`) | `IncidentDrawer.tsx:167-177` -> `page.tsx:173-184` (`lsgApi.recoverSession` in `api.ts:160-170`) | `POST /api/v1/atee/sessions/{session_id}/recover` (`unified_v1.py:904-1001`) | `require_roles(REVIEWER, ADMIN)` -> M3 `IncidentResponseService.recover_incident` -> `RecoveryManager` -> M2 `AgentOrchestrator.restore_clean_context` | Updates `session_states` (`suspended=False`, `allowed_tools=['file.read','file']`), updates `incidents` (`RECOVERED`, preserves `strike_count`), inserts `incident_events` & `security_events` (`RECOVERY`) | `API-VERIFIED`, `TEST-VERIFIED` (`tests/test_integrated_end_to_end.py`, `member3-.../tests/test_killswitch_recovery.py`) |
| **REVIEW & DECIDE / CONFIRM & EXECUTE / REJECT ACTION / Tamper Checkbox** (`ApprovalInbox`) | `ApprovalInbox.tsx:35-64` -> `page.tsx:154-165` (`lsgApi.submitApprovalDecision` in `api.ts:138-154`) | `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}/decision` (`unified_v1.py:740-878`) | `require_roles(REVIEWER, ADMIN)` -> digest/TTL/replay checks -> M1 `decide_approval` -> `execute_action` -> `ControlledExecutionBroker` | Validates `action_digest` (sets `REPLAY_REJECTED` on mismatch -> `400`), checks expiry (`410`) & replay (`409`), atomically updates `approval_requests` (`APPROVED`/`REJECTED`, `used_at`), inserts `security_events` | `API-VERIFIED`, `TEST-VERIFIED` (`tests/test_integrated_end_to_end.py`, `backend_gateway/tests/test_gateway.py`) |
| **Session Trace Input, TRACE Button & Quick Pills** (`AuditTimeline`) | `AuditTimeline.tsx:25-88` -> `page.tsx:115-126` (`lsgApi.getCorrelatedTimeline` in `api.ts:121-133`) | `GET /api/v1/audit/timeline` (`unified_v1.py:664-690`) | `unified_v1.v1_get_correlated_timeline` | Reads `security_events` scoped by `tenant_id` + `session_id` | `API-VERIFIED`, `TEST-VERIFIED` (`member4-.../tests/test_audit_api.py`) |
| **RUN / RUN ALL SCENARIOS Buttons** (`EvaluationPanel`) | `EvaluationPanel.tsx:18-38` -> `page.tsx:167-171` (`lsgApi.runScenario` in `api.ts:156-159`) | `GET /api/v1/scenarios`, `POST /api/v1/scenarios/{scenario_id}/run` (`unified_v1.py:1263-1384`) | M2 `ThreatDetector.scan_text` -> M1 `SecurityGatewayService.propose_action` -> 7D Policy -> Broker / M3 ATEE & DTDE | Inserts `tasks`, `security_events`, optional `approval_requests` / M3 rows | `API-VERIFIED`, `TEST-VERIFIED` (`tests/test_integrated_end_to_end.py`) |

---

## 2. Backend Endpoints NOT Exposed in the Next.js Frontend UI

| Endpoint | Source Location | Purpose & Auth | Test / Verification |
| --- | --- | --- | --- |
| `GET /api/health` | `backend_gateway/backend/app/main.py:200-217` | DB connectivity health check (public). | `TEST-VERIFIED` (`backend_gateway/tests/test_api.py`) |
| `POST /api/tasks` | `backend_gateway/backend/app/main.py:268-311` | Create scoped `TaskRecord` (`get_current_principal`). | `TEST-VERIFIED` (`backend_gateway/tests/test_api.py`) |
| `POST /api/agent/propose` | `backend_gateway/backend/app/main.py:319-327` | Direct gateway action proposal returning 7D `dimensions` (`get_current_principal`). | `TEST-VERIFIED` (`backend_gateway/tests/test_gateway.py`) |
| `POST /api/gateway/evaluate` | `backend_gateway/backend/app/main.py:330-338` | Dry-run policy evaluation without broker execution (`get_current_principal`). | `TEST-VERIFIED` (`backend_gateway/tests/test_api.py`) |
| `POST /api/gateway/execute` | `backend_gateway/backend/app/main.py:341-354` | Execute action with optional `approval_id` (`get_current_principal`). | `TEST-VERIFIED` (`backend_gateway/tests/test_gateway.py`) |
| `GET /api/policies` & `POST /api/policies` | `backend_gateway/backend/app/main.py:362-442` | List policy rules (any auth) / upsert non-baseline custom rules (`ADMIN` only; baseline protected `403`). | `TEST-VERIFIED` (`backend_gateway/tests/test_api.py`) |
| `GET /api/approvals`, `GET /api/approvals/{id}`, `POST /api/approvals/{id}/decide` | `backend_gateway/backend/app/main.py:450-490` | Member 1 approval listing & decision (marks `APPROVED`/`REJECTED` without immediate execution). | `TEST-VERIFIED` (`backend_gateway/tests/test_gateway.py`) |
| `GET /api/security-events` | `backend_gateway/backend/app/main.py:498-534` | Raw Member 1 `SecurityEvent` list including 7-dimension `dimensions` dict. | `TEST-VERIFIED` (`backend_gateway/tests/test_api.py`) |
| `GET /api/v1/agent/tasks/{task_id}` | `backend_gateway/backend/app/unified_v1.py:485-497` | Fetch persisted `agent_tasks` state (`owner` or `ADMIN`/`REVIEWER`). | `SOURCE-VERIFIED` |
| `POST /api/v1/threat/scan` | `backend_gateway/backend/app/unified_v1.py:515-532` | Standalone `ThreatDetector.scan_text` endpoint (`get_current_principal`). | `SOURCE-VERIFIED` |
| `POST /api/v1/audit/events`, `GET /api/v1/audit/events/{event_id}` | `backend_gateway/backend/app/unified_v1.py:540-597, 650-661` | Ingest redacted audit event (`REVIEWER`/`ADMIN`) and fetch single event by ID. | `SOURCE-VERIFIED` |
| `GET /api/v1/incidents` | `backend_gateway/backend/app/unified_v1.py:886-901` | List Member 3 `IncidentRecord` objects (`REVIEWER`/`ADMIN`). | `API-VERIFIED` |

---

## 3. Standalone Module Entry Points (Not Launched by `start_app.ps1`)

| Module | Standalone Entry Point | Role in Unified System |
| --- | --- | --- |
| **Member 2 Standalone API** | `agent_module/api.py` (`AgentService` + FastAPI/stdlib HTTP fallback) | Replaced in unified mode by `unified_v1.py` calling `AgentOrchestrator` + `InProcessGatewayClient`. |
| **Member 3 Standalone API** | `member3-atee-dtde-killswitch/src/member3_incident_response/app.py` & `api/routes.py` | Replaced in unified mode by in-process `IncidentResponseService` wired into `SecurityGatewayService` + `/api/v1/incidents` & `/api/v1/atee/sessions/{id}/recover`. |
| **Member 4 Standalone Backend & Eval** | `member4-dashboard-audit-testing/backend/app/main.py` & `evaluation/run_evaluation.py` | Replaced in unified mode by `unified_v1.py`. Standalone stubs (`MockATEEDTDEServiceStub(strike_threshold=3)`) remain used by `member4-dashboard-audit-testing/backend/tests/` and `evaluation/run_evaluation.py`. |

---

## 4. Database Persistence Map (`lsg_unified.db`)

| Table | ORM / Schema Owner | Written By | Key Security Invariants |
| --- | --- | --- | --- |
| `principal_accounts` | `backend_gateway/.../entities.py:9-24` | `auth.seed_demo_accounts` | Stores salted PBKDF2-HMAC-SHA256 `password_hash`, `role`, `tenant_id`. |
| `auth_sessions` | `backend_gateway/.../entities.py:26-41` | `auth.authenticate_user`, `revoke_session` | Stores SHA-256 `token_hash` (never raw token), `expires_at`, `is_revoked`. |
| `tasks` | `backend_gateway/.../entities.py:44-59` | `POST /api/tasks`, `unified_v1`, `InProcessGatewayClient` | Enforces `owner_principal`, `tenant_id`, `allowed_tools`, `allowed_resources` (`WHY` dimension). |
| `policy_rules` | `backend_gateway/.../entities.py:62-80` | `seed_demo_policies`, `POST /api/policies` | Baseline rules immutable (`is_system_baseline=True`). |
| `approval_requests` | `backend_gateway/.../entities.py:83-114` | `SecurityGatewayService`, `decide_approval` | SHA-256 `action_digest`, `expires_at`, atomic `used_at IS NULL` check. |
| `security_events` | `backend_gateway/.../entities.py:117-156` | `SecurityGatewayService`, `unified_v1` | Redacted pre-DB via `contracts.redaction` & `redact_sensitive_data`; no raw decoy payloads. |
| `agent_tasks` | `agent_module/storage.py:45-61` | `TaskStateStore.save_task` | Persists pause/resume `AgentRunResult` after `redact_secrets`. |
| `incidents`, `incident_events`, `session_states`, `decoy_deliveries` | `member3-.../storage.py:85-168` | `IncidentRepository` (M3 SQLite) | Tracks Strike 1/2, phases, `suspended` state, least-privilege `allowed_tools`, metadata-only decoy logs; auto-redacts JSON columns. |

---

## 5. Automated Test Suite Summary (Executed & `TEST-VERIFIED`)

| Suite | Command | Result | What It Verifies |
| --- | --- | --- | --- |
| **Root Integrated E2E & Member 2** | `.\.venv\Scripts\python.exe -m pytest tests -v` | **24 passed** | Unauthenticated `401` across `/api/v1/*`, Workflows A–H end-to-end across M1–M4, tenant isolation, all 10 unified scenarios, provenance isolation, threat detector, AST check for zero direct connector imports in `agent_module`. |
| **Member 1 Gateway** | `backend_gateway` -> `pytest tests -v` | **28 passed** | Auth/PBKDF2/expiry/RBAC, strict `CanonicalActionRequest` anti-spoofing, 7-dimension policy engine, symlink/path traversal, SQL injection/views, one-time approval digest/tamper/replay/expiry. |
| **Member 3 ATEE/DTDE/Kill Switch** | `member3-atee-dtde-killswitch` -> `pytest tests -v` | **13 passed** | Multi-tool correlation Strike 2 suspension, `INTENSIVE_5M`->`EXTENDED_20M`->`EXTENDED_POST_20M` & 10s scheduler, DTDE policy gating & zero real data leakage, Kill Switch halt & least-privilege recovery. |
| **Member 4 Standalone Audit & Eval** | `member4-dashboard-audit-testing\backend` -> `pytest tests -v` | **17 passed** | Approval tamper (`400`), replay (`409`), expiry (`410`), 10 standalone mock scenarios, audit timeline & recovery, secret/decoy redaction. |

