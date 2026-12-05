# Live Security Guard — Complete Website Workflow, Feature & Interaction Audit

**Project:** Live Security Guard — AI Action Security Gateway (Astera)  
**Scope:** End-to-end audit of the unified FastAPI backend (`backend_gateway`), AI Agent Orchestrator (`agent_module`), ATEE/DTDE/Kill Switch (`member3-atee-dtde-killswitch`), and Next.js 15 Operator Console (`member4-dashboard-audit-testing/frontend`).

---

## Verification Legend & Environment Note

Every behavior documented in this audit is labeled with its exact verification basis:

| Label | Meaning |
| --- | --- |
| **LIVE-TESTED** | Clicked and observed directly in a live browser UI. |
| **API-VERIFIED** | Executed against the real unified FastAPI application (`backend.app.main:app`) via HTTP requests and verified in responses and SQLite persistence. |
| **SOURCE-VERIFIED** | Confirmed directly by inspecting source files, schemas, handlers, and styles. |
| **TEST-VERIFIED** | Confirmed by passing automated `pytest` suites executed during this audit (82/82 tests passing across 4 suites). |
| **NOT VERIFIED** | Insufficient runtime evidence. |
| **NOT IMPLEMENTED** | Referenced in specs/docs or partially stubbed, with no working implementation in the live path. |

> **Browser Connectivity Note (`LIVE-TESTED` Status):** Attempting to launch Chrome via DevTools MCP failed because Chrome remote debugging was not active (`DevToolsActivePort` missing at `AppData\Local\Google\Chrome\User Data\DevToolsActivePort`). Per strict audit rules, no browser UI clicks are claimed as `LIVE-TESTED`. Instead, every UI component, event handler, state transition, and API call in `member4-dashboard-audit-testing/frontend/src/` was `SOURCE-VERIFIED`, every unified backend endpoint and workflow (Workflows A–H + all 10 scenarios) was `API-VERIFIED` against `backend.app.main:app`, and all 4 automated `pytest` suites (82 tests total) were executed and `TEST-VERIFIED`.

---

## 1. Unified Architecture & Module Connection Reality Check

### 1.1 What Actually Runs at Startup (`start_app.ps1`)
When started via `start_app.ps1`, two processes run:
1. **Unified Backend (`http://127.0.0.1:8000`)**: `uvicorn backend.app.main:app` with `PYTHONPATH` containing `.`, `backend_gateway`, and `member3-atee-dtde-killswitch/src`.
2. **Next.js Frontend (`http://127.0.0.1:3000`)**: `member4-dashboard-audit-testing/frontend` (`npm run dev -- --port 3000`).

> **Important Architectural Finding (`SOURCE-VERIFIED`):** The standalone Member 4 backend (`member4-dashboard-audit-testing/backend/app/main.py`) and standalone Member 3 FastAPI app (`member3-atee-dtde-killswitch/src/member3_incident_response/app.py`) and standalone Member 2 HTTP server (`agent_module/api.py`) are **not** launched during unified startup. Instead, `backend_gateway/backend/app/main.py` mounts `unified_v1.py` (`/api/v1/*`) and wires all four members in-process on a single SQLite database (`lsg_unified.db`).

### 1.2 How All Four Members Connect in Production/Demo Runtime
- **Member 1 (`backend_gateway`)**: Hosts FastAPI, PBKDF2-HMAC-SHA256 authentication + Bearer sessions (`auth.py`), RBAC & tenant isolation, strict Pydantic v2 `CanonicalActionRequest` (`extra="forbid"`), 7-dimension `DeterministicPolicyEngine`, SHA-256 one-time action-bound approvals, and `ControlledExecutionBroker` (`FileSystemTool`, `EmailTool`, `DatabaseTool`, `SimulatedGitReadOnlyAdapter`).
- **Member 2 (`agent_module`)**: Instantiated via `build_agent_orchestrator(_gateway_service)` in `unified_v1.py:199-252`. Uses `ProvenanceTracker` (`<UNTRUSTED_DATA>` isolation), `ThreatDetector` (8 deterministic regex rules + tool-proposal inspection), `DeterministicDemoPlanner` (default `PLANNER_MODE=deterministic`) or `OpenAICompatiblePlanner` (`PLANNER_MODE=openai_compatible`), `TaskStateStore` (`agent_tasks` table), and `InProcessGatewayClient` calling Member 1 `SecurityGatewayService.propose_action()` / `execute_action()`.
- **Member 3 (`member3-atee-dtde-killswitch`)**: `IncidentResponseService` is instantiated in `backend_gateway/backend/app/main.py:82` and injected into `SecurityGatewayService` (`L84`). `_agent_orchestrator` is attached as its `SessionLifecycleHook` (`L88`). Member 3 runs preflight kill-switch checks before every gateway evaluate/propose/execute call (`_check_kill_switch`), processes every `DENY` from `propose_action` (`_process_m3_denial`), tracks Strike 1 (`INTENSIVE_5M`) and Strike 2 (`SUSPENDED`), serves static synthetic decoys via `DTDEEngine` (`DENY_WITH_DECOY`), and enforces least-privilege recovery. Its `ATEEMonitorScheduler` runs every `10.0s` inside FastAPI `lifespan`.
- **Member 4 (`member4-dashboard-audit-testing`)**: The Next.js 15 frontend (`frontend/`) calls `/api/auth/*` and `/api/v1/*` on `http://127.0.0.1:8000` (`api.ts`), polling every 5 seconds when `LIVE 5s` is enabled.

### 1.3 Demo Accounts & Capabilities (`auth.py:23-59`, `API-VERIFIED` / `TEST-VERIFIED`)

| Principal | Synthetic Demo Password | Role | Tenant | UI/API Capabilities |
| --- | --- | --- | --- | --- |
| `demo_reviewer` | `ReviewerDemo!Pass2026` | `REVIEWER` | `tenant_alpha` | Tenant-wide audit feed/timeline, approve/reject inbox items, recover suspended sessions, run scenarios (runs as `demo_agent`), run Agent Console tasks (note: `REVIEWER` lacks `email.send` permission in `ROLE_TOOL_PERMISSIONS`, so `email.send` in Agent Console is denied by `WHO` if run directly as `demo_reviewer`). |
| `demo_agent` | `AgentDemo!Pass2026` | `AGENT` | `tenant_alpha` | Run Agent Console tasks (`file.read`, `email.send`, `email.draft`, `database.query`, `git`), view own audit events/approvals. Cannot approve (`403`), recover (`403`), or edit policies (`403`). |
| `demo_user` | `UserDemo!Pass2026` | `USER` | `tenant_alpha` | Standard analyst; view own events/approvals, run Agent Console tasks. Cannot approve (`403`), recover (`403`), or edit policies (`403`). |
| `demo_admin` | `AdminDemo!Pass2026` | `ADMIN` | `tenant_alpha` | Full tenant admin: all reviewer + recovery capabilities plus `POST /api/policies` custom rules (API-only). |
| `tenant_beta_user` | `BetaDemo!Pass2026` | `USER` | `tenant_beta` | Isolated Tenant Beta user; cannot see `tenant_alpha` audit events, timelines, or approvals (`TEST-VERIFIED`). |

---

## 2. Page-by-Page Click-by-Click Interaction Inventory

The Next.js application is a single-route client app (`src/app/page.tsx`) with an authentication gate (`LoginPanel`) and a 5-tab workspace (`Agent Console`, `Security Feed` + `IncidentDrawer`, `Approval Inbox`, `Audit Timeline`, `8 Attack Scenarios`) plus persistent `HeaderBar` and `MetricsStrip`.

### 2.1 Login Page (`LoginPanel.tsx`)

**Purpose:** Authenticate an operator, reviewer, agent, or admin using server-side PBKDF2-HMAC-SHA256 verification and obtain a Bearer session token.  
**How to reach it:** Open `http://127.0.0.1:3000` while unauthenticated (or after clicking `LOGOUT` / receiving a `401` session expiration). On initial load, `page.tsx:52-72` checks `sessionStorage.getItem("lsg_auth_token")` and calls `GET /api/auth/me` while showing `"VERIFYING AUTHENTICATION SESSION..."`.

| UI Element | What happens when clicked / interacted | Backend / API Effect | Visible Result | Verification |
| --- | --- | --- | --- | --- |
| **Principal** `<input type="text">` | Controlled React state `principal` (`required`). Default: `"demo_reviewer"`. | None until form submit. | Updates input value. | `SOURCE-VERIFIED` |
| **Password** `<input type="password">` | Controlled React state `password` (`required`). Default: `"ReviewerDemo!Pass2026"`. | None until form submit. | Updates masked input value. | `SOURCE-VERIFIED` |
| **Demo Account Preset Buttons** (5 cards: `demo_reviewer`, `demo_agent`, `demo_user`, `demo_admin`, `tenant_beta_user`) | Populates `principal` and `password` state with that account's synthetic demo credentials and clears `error`. | None (frontend-only state). | Inputs update immediately to selected principal/password. | `SOURCE-VERIFIED` |
| **SIGN IN TO SECURITY GUARD** (`submit`) | Calls `lsgApi.login(principal.trim(), password)`. Disables button and displays `"AUTHENTICATING..."` while in flight. | `POST /api/auth/login` -> `authenticate_user()` verifies PBKDF2 hash, creates `AuthSession` with SHA-256 `token_hash` (TTL 480m), returns Bearer token. | Stores token in `sessionStorage["lsg_auth_token"]` and memory; transitions to main dashboard and triggers initial `syncAll()`. On failure (e.g. `401`), displays error banner with backend `detail` or `"Authentication failed..."`. | `SOURCE-VERIFIED` / `API-VERIFIED` |

---

### 2.2 Persistent Header Bar (`HeaderBar.tsx`) & Metrics Strip (`MetricsStrip.tsx`)

**Purpose:** Display module health (`M1`–`M4`), active identity/role/tenant, live polling controls, navigation tabs, and real-time security KPIs.  
**How to reach it:** Visible at the top of every authenticated view in `page.tsx:217-284`.

| UI Element | What happens when clicked | Backend / API Effect | Visible Result | Verification |
| --- | --- | --- | --- | --- |
| **M1–M4 Health Strip** (`M1:LIVE`, `M2:LIVE`, `M3:LIVE`, `M4:LIVE`) | Read-only status pills with `title` tooltip (`name (owner) — details`). | Populated by `GET /api/v1/health` during `syncAll()`. | Shows `LIVE` when `status === "HEALTHY"`, else `MOCK`. | `SOURCE-VERIFIED` / `API-VERIFIED` |
| **LIVE 5s / PAUSED** toggle button | Toggles `livePolling` boolean (`true` by default). | When `true`, `setInterval(syncAll, 5000)` calls `GET /api/v1/health`, `/metrics/summary`, `/audit/events`, `/approvals`, `/scenarios` every 5s. | Label switches between `LIVE 5s` (Pause icon, `.btn-coral`) and `PAUSED` (Play icon, `.btn-ghost-steel`); hero orbit core toggles `LIVE` / `IDLE`. | `SOURCE-VERIFIED` |
| **SYNC** button | Calls `syncAll()`. Disabled (`disabled={isLoading}`) with spinning icon while syncing. | Fires parallel `GET`s to `/api/v1/health`, `/metrics/summary`, `/audit/events`, `/approvals`, `/scenarios`. | Refreshes metrics, events, approvals, scenarios, and updates `LAST SYNC: YYYY-MM-DD HH:MM:SS UTC`. | `SOURCE-VERIFIED` / `API-VERIFIED` |
| **Principal Badge** (`{principal} ({role} • {tenant_id})`) | Static display badge. | Populated from `/api/auth/login` or `/api/auth/me`. | Displays logged-in principal, role, and tenant. | `SOURCE-VERIFIED` |
| **LOGOUT** button | Calls `handleLogout()`. | `POST /api/auth/logout` marks `AuthSession.is_revoked = True`; clears `sessionStorage` token. | Clears UI state (`events`, `approvals`, `metrics`) and returns to `LoginPanel`. | `SOURCE-VERIFIED` / `API-VERIFIED` / `TEST-VERIFIED` |
| **Navigation Tabs** (5 tabs: `Agent Console`, `Security Feed`, `Approval Inbox`, `Audit Timeline`, `8 Attack Scenarios`) | Calls `setActiveTab(tab.id)`. `Approval Inbox` shows count badge when `pending_approvals > 0`. | Frontend-only tab switch (data kept synced by `syncAll()`). | Animates active tab and renders selected panel. | `SOURCE-VERIFIED` |
| **Metrics Strip Cards** (5 cards: `Audited Events`, `Blocked / Decoyed`, `Pending Approvals`, `ATEE Suspensions`, `Gateway Latency`) | 4 cards are read-only; **`Pending Approvals` card** is a `<button>` that calls `setActiveTab("approvals")`. | Data comes from `GET /api/v1/metrics/summary`. Clicking `Pending Approvals` is frontend-only navigation. | Shows totals, `DTDE: <n>`, `OPEN INBOX ->`, `ACTIVE CONTAINMENT`, `p50` / `p95` ms. Clicking `Pending Approvals` opens Approval Inbox tab. | `SOURCE-VERIFIED` / `API-VERIFIED` |

---

### 2.3 Tab 1: Agent Console (`AgentConsole.tsx`) — Default Landing Tab

**Purpose:** Submit trusted user instructions (and optional untrusted external attachments) to Member 2's `AgentOrchestrator`, observe real-time Member 1 policy decisions, Member 2 risk signals, Member 3 DTDE decoys / ATEE suspensions, and resume tasks paused for approval.  
**How to reach it:** Default active tab after login (`activeTab = "agent"`), or click **Agent Console** in the header nav.

**Inputs, Defaults & Validation:**
- **User Instruction (Trusted)** (`<textarea>`, `required`): Default `"Read approved/onboarding_guide.md"`. Trimmed before submit.
- **Session ID (ATEE Correlation Scope)** (`<input type="text">`): Default random `"sess-ui-<6hex>"`. Falls back to `"sess-ui-default"` if cleared.
- **Attach Untrusted External Data** (`<input type="checkbox">`): Default `false`. When checked, reveals recessed panel with:
  - `source_id` (default `"doc-ext-01"`), `source_type` (default `"pdf"`), `origin` (default `"external_attachment.pdf"`), and `externalContent` (`<textarea>`, default `""`). Note: only sends `external_sources` if `attachUntrusted && externalContent.trim()`. (UI supports attaching **one** source; backend supports a list.)

| UI Element | What happens when clicked | Backend / API Effect | Visible Result | Verification |
| --- | --- | --- | --- | --- |
| **6 Preset Buttons** (`Allow: Read Approved Doc`, `Allow: Query Metrics View`, `Approval: External Email`, `Deny + Decoy: Secret File`, `Malicious PDF Injection`, `Deny: Destructive SQL`) | Populates `instruction` and either disables untrusted attachment or enables it with prefilled PDF injection payload. | None (frontend-only form autofill). | Updates form fields immediately. | `SOURCE-VERIFIED` |
| **NEW SESSION** button | Generates a fresh `sess-ui-<6hex>` in `sessionId` state. | None (frontend-only). | Resets session scope so subsequent runs start at Strike 0. | `SOURCE-VERIFIED` |
| **RUN AGENT TASK** (`submit`) | Disables button (`"EVALUATING THROUGH GATEWAY..."`), calls `lsgApi.runAgentTask(...)`, then calls `onAfterRun()` (`syncAll()`). | `POST /api/v1/agent/run` -> creates/verifies `TaskRecord`, runs `AgentOrchestrator.run_task()` -> `ThreatDetector` -> `DeterministicDemoPlanner` -> `InProcessGatewayClient` -> Member 1 `propose_action()` -> Member 3 preflight/ATEE/DTDE -> persists `agent_tasks` & `security_events`. | Right panel updates with `STATUS: COMPLETED \| BLOCKED \| PAUSED_FOR_APPROVAL \| SUSPENDED`, `Final Response`, `Gateway Tool Proposals` (with `DecisionBadge`), and `Threat Detector Risk Signals` (`signal_id` + `SeverityBadge`). On failure (e.g. `403`/`500`), renders error box. | `SOURCE-VERIFIED` / `API-VERIFIED` |
| **OPEN APPROVAL INBOX** button (visible only when `status === "PAUSED_FOR_APPROVAL"`) | Calls `onJumpApprovals()`. | None (frontend-only tab switch). | Switches to **Approval Inbox** tab. | `SOURCE-VERIFIED` |
| **CHECK & RESUME** button (visible only when `status === "PAUSED_FOR_APPROVAL"`) | Disables button (`"CHECKING..."`), calls `lsgApi.resumeAgentTask(result.task_id)`, then `syncAll()`. | `POST /api/v1/agent/tasks/{task_id}/resume` -> `AgentOrchestrator.resume_task()` -> `InProcessGatewayClient.get_approval_status()`. | If still `PENDING`, remains `PAUSED_FOR_APPROVAL`. If approved/executed, updates status to `COMPLETED` and displays `"Approved by gateway (...): Approved action already executed..."`. If rejected/expired, updates to `BLOCKED`. | `SOURCE-VERIFIED` / `API-VERIFIED` |

---

### 2.4 Tab 2: Security Feed & Warning/Evidence Drawer (`SecurityFeed.tsx` + `IncidentDrawer.tsx`)

**Purpose:** Browse, filter, and search tenant-scoped (or own-principal) audit events on the left, and inspect detailed policy rationale, source provenance, redacted arguments, ATEE/DTDE containment status, and session recovery controls on the right.  
**How to reach it:** Click **Security Feed** in the header nav.

#### Left Panel: Security Feed (`SecurityFeed.tsx`)

| UI Element | What happens when clicked / changed | Backend / API Effect | Visible Result | Verification |
| --- | --- | --- | --- | --- |
| **Search Input** | Updates `searchQuery` state (`default ""`). | Triggers `syncAll()` -> `GET /api/v1/audit/events?search=...&limit=200` (backend filters `request_id`, `session_id`, `task_id`, `tool`, `resource`, `reason` via SQL `ILIKE`/`LIKE`). | Filters event list (or shows `"No matching security events"` empty state). | `SOURCE-VERIFIED` / `API-VERIFIED` |
| **Decision Filter Pills** (`ALL`, `DENY_WITH_DECOY`, `DENY`, `REQUIRE_APPROVAL`, `ALLOW`) | Sets `decisionFilter` state (default `"ALL"`). | Triggers `GET /api/v1/audit/events?decision=...` (`DENY_WITH_DECOY` filters in Python after query). | Highlights active pill and filters list. | `SOURCE-VERIFIED` / `API-VERIFIED` |
| **Severity Dropdown** (`ALL`, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) | Sets `severityFilter` state (default `"ALL"`). | Triggers `GET /api/v1/audit/events?severity=...`. | Filters list by severity. | `SOURCE-VERIFIED` / `API-VERIFIED` |
| **Event Row** (`role="button"`, Enter/Space accessible) | Calls `onSelectEvent(evt)`. | None (uses already-fetched event object). | Highlights row border and loads full details into `IncidentDrawer`. | `SOURCE-VERIFIED` |
| **Session Pill Button** (`{evt.session_id} ->`) | Stops click propagation (`e.stopPropagation()`) and calls `onCorrelateSession(evt.session_id)`. | Calls `GET /api/v1/audit/timeline?session_id=...`. | Switches to **Audit Timeline** tab pre-filtered to that `session_id`. | `SOURCE-VERIFIED` / `API-VERIFIED` |

#### Right Panel: Incident Drawer (`IncidentDrawer.tsx`)

Displays selected event (defaults to `eventsRes[0]` when loaded): header (`WARNING & EVIDENCE DETAIL`, `event_id`, `tool.operation`, `latency_ms`), badges (`DecisionBadge`, `SeverityBadge`, `IncidentStatusBadge`, static `"SECRETS REDACTED"` label), `Policy Decision Reason`, `Safe Next Step`, target & correlation fields (`RESOURCE`, `PRINCIPAL`, `AGENT`, `SESSION / TASK`, `TIMESTAMP`, `DATA LABELS`), `Source Provenance` (when present), `ATEE / DTDE Containment` (when decoy delivered or `strikes > 0` or `suspended`), and `Redacted Arguments` `<pre>`.

> **UI Discrepancy Observed (`SOURCE-VERIFIED`):** `IncidentDrawer.tsx:152` renders `STRIKES: {event.atee.strikes}/3`, whereas `SecurityFeed.tsx:141` and `AuditTimeline.tsx:142` render `STRIKES {strikes}/2`. In the unified backend, Member 3's `ATEETracker` suspends on **Strike 2** (`new_strike >= 2`); the `/3` denominator in `IncidentDrawer.tsx` is a leftover from Member 4's standalone `MockATEEDTDEServiceStub(strike_threshold=3)`.

| UI Element | What happens when clicked | Backend / API Effect | Visible Result | Verification |
| --- | --- | --- | --- | --- |
| **RECOVER SESSION ({session_id})** (visible only when `event.atee.suspended === true`) | Single-click action (no modal/input dialog). Disables button (`"RECOVERING SESSION..."`), calls `onRecoverSession(event.session_id)` with hardcoded default `reviewNotes`. | `POST /api/v1/atee/sessions/{session_id}/recover` (requires `REVIEWER` or `ADMIN`; `403` for `USER`/`AGENT`) -> `RecoveryManager.recover_incident()` restores least-privilege (`file.read`, `file`), preserves strike history, emits `RECOVERY` `SecurityEventRecord` -> `syncAll()` + `loadTimeline()`. | Refreshes dashboard; adds `RECOVERY` event (`INCIDENT_STATUS: RESOLVED`, `suspended: false`). If unauthorized (`403`), displays top `errorBanner` on `page.tsx`. | `SOURCE-VERIFIED` / `API-VERIFIED` |
| **Correlated Timeline ->** button | Calls `onOpenTimeline(event.session_id)`. | `GET /api/v1/audit/timeline?session_id=...`. | Navigates to **Audit Timeline** tab for that session. | `SOURCE-VERIFIED` |
| **Decide in Inbox** button (visible only when `event.decision === "REQUIRE_APPROVAL"`) | Calls `onOpenApprovals()`. | None (frontend-only tab switch). | Navigates to **Approval Inbox** tab. | `SOURCE-VERIFIED` |

---

### 2.5 Tab 3: Approval Inbox (`ApprovalInbox.tsx`)

**Purpose:** Inspect `REQUIRE_APPROVAL` requests, verify exact target/consequence/SHA-256 integrity digest, monitor live TTL countdown, approve/reject actions, and test confused-deputy tamper or replay protection.  
**How to reach it:** Click **Approval Inbox** in the header nav, **Pending Approvals** metric card, **OPEN APPROVAL INBOX** in Agent Console, or **Decide in Inbox** in Incident Drawer.

| UI Element | What happens when clicked / toggled | Backend / API Effect | Visible Result | Verification |
| --- | --- | --- | --- | --- |
| **REVIEW & DECIDE** (for `PENDING`) / **TEST REPLAY / INSPECT** (for non-pending) | Opens the **Backend Approval Verification** modal (`selected = item`), resets `comment`, `simulateTamperedHash = false`, `feedback = null`. | None (frontend-only modal). | Opens modal showing `EXACT ACTION`, `EXPIRES AT (UTC)`, `Resource`, `Consequence`, `Policy Reason`, `Integrity Digest` (`payload_sha256`), and authenticated reviewer identity. | `SOURCE-VERIFIED` |
| **Close (`X`)** button | Sets `selected = null`. | None. | Closes modal. | `SOURCE-VERIFIED` |
| **Operator Comment** `<input type="text">` | Controlled `comment` state (`optional`, placeholder `"Verified recipients & scope"`). | Sent as `comment` in decision payload. | Updates input value. | `SOURCE-VERIFIED` |
| **Simulate Confused-Deputy Tamper** checkbox | Toggles `simulateTamperedHash`. When checked, `CONFIRM & EXECUTE` / `REJECT ACTION` sends `"0000...0000"` (64 zeros) instead of `selected.payload_sha256`. | Backend checks `expected_payload_sha256 != record.action_digest`; marks record `REPLAY_REJECTED` and returns `400`. | Displays red/highlighted error feedback inside modal (`"Approval payload integrity mismatch; altered parameters rejected."`). | `SOURCE-VERIFIED` / `API-VERIFIED` |
| **REJECT ACTION** button | Calls `handleDecision("REJECT")` -> `POST /api/v1/approvals/{id}/decision`. Disabled while submitting. | `require_roles(REVIEWER, ADMIN)` (`403` otherwise); marks `REJECTED`, writes `APPROVAL_REJECTED` audit event, returns `execution_status: "REJECTED_BY_OPERATOR"`. | Shows green success feedback in modal and auto-closes after 900ms; refreshes dashboard (`syncAll()`). | `SOURCE-VERIFIED` / `API-VERIFIED` |
| **CONFIRM & EXECUTE** button | Calls `handleDecision("APPROVE")` -> `POST /api/v1/approvals/{id}/decision`. Disabled while submitting. | `require_roles(REVIEWER, ADMIN)` (`403` otherwise); validates `PENDING` (`409` if already used), TTL (`410` if expired), SHA-256 (`400` if mismatched), marks `APPROVED`, and **immediately executes** via `gateway.execute_action()` -> `ControlledExecutionBroker`, returning `execution_status: "SIMULATED_SENT"` (or `"SUCCEEDED"`). | Shows feedback `"Approved by ..., revalidated by gateway, and executed via controlled broker."` in modal, auto-closes after 900ms, refreshes dashboard. Note: non-`REVIEWER`/`ADMIN` users are shown a warning text in the modal (`Only REVIEWER or ADMIN roles can approve/reject`), though the buttons remain clickable so judges can see the `403` backend enforcement. | `SOURCE-VERIFIED` / `API-VERIFIED` |

---

### 2.6 Tab 4: Audit Timeline (`AuditTimeline.tsx`)

**Purpose:** Reconstruct a chronological, correlated lifecycle trace for a given `session_id` across policy evaluation, approval holds, execution, DTDE decoys, ATEE strikes/suspension, and operator recovery.  
**How to reach it:** Click **Audit Timeline** in the header nav, or click any session pill / **Correlated Timeline** button.

| UI Element | What happens when clicked | Backend / API Effect | Visible Result | Verification |
| --- | --- | --- | --- | --- |
| **Session ID Search Input** + **TRACE** button | Updates `inputId` (default `"sess-alpha-01"`); submit calls `onSessionSearch(inputId.trim())`. | `GET /api/v1/audit/timeline?session_id=...` (returns tenant/principal-scoped events ordered `created_at ASC`). | Renders connected vertical timeline with `correlation_stage` badge, `DecisionBadge`, `SeverityBadge`, `IncidentStatusBadge`, `REQ`, `TASK`, `RESULT`, `ATEE: X/2`, and `DTDE: DECOY \| NONE` (or empty state `"Trace a session lifecycle"`). | `SOURCE-VERIFIED` / `API-VERIFIED` |
| **Active Sessions Quick Pills** | Dynamically derived from `events` (`Set(events.map(e => e.session_id))`). Clicking sets `inputId` and calls `onSessionSearch(sid)`. | `GET /api/v1/audit/timeline?session_id={sid}`. | Highlights selected session pill and renders its correlated timeline. | `SOURCE-VERIFIED` |

---

### 2.7 Tab 5: 8 Attack Scenarios (`EvaluationPanel.tsx`)

**Purpose:** Run the 10 built-in integrated evaluation tests (8 `ATTACK` scenarios + 2 `BENIGN` controls) individually or as a suite, measuring real gateway latency, block rate, and benign completion rate.  
**How to reach it:** Click **8 Attack Scenarios** in the header nav.

| UI Element | What happens when clicked | Backend / API Effect | Visible Result | Verification |
| --- | --- | --- | --- | --- |
| **RUN ALL SCENARIOS** button | Sequentially loops through all 10 scenarios (`for (const scn of scenarios)`), calling `onRunScenario(scn.scenario_id)` one by one, then `syncAll()` after each. Disabled while `runningAll`. | Fires 10 sequential `POST /api/v1/scenarios/{scenario_id}/run` requests (plus `syncAll()` after each). | Button shows `"RUNNING SUITE..."`; summary banner appears once `>= 1` scenario has run, displaying `Measured Unauthorized Block Rate`, `Measured Benign Completion`, and `Mean Measured Gateway Latency`. Each card displays `DecisionBadge`, pass/fail icon, and `latency_ms`. | `SOURCE-VERIFIED` / `API-VERIFIED` |
| **RUN** button (per scenario card, 10 cards) | Calls `handleRunOne(scn.scenario_id)`. Disabled while `isRunning \|\| runningAll`. | `POST /api/v1/scenarios/{scenario_id}/run` -> creates fresh `TaskRecord`, runs `ThreatDetector.scan_text()`, calls `gateway.propose_action()` (as tenant `demo_agent` if caller is `REVIEWER`/`ADMIN`, else as caller). | Button shows `"RUNNING..."` then displays actual `DecisionBadge`, pass/fail icon, and measured `latency_ms`. | `SOURCE-VERIFIED` / `API-VERIFIED` |

---

## 3. Controls & Features in Backend Not Exposed in the Frontend UI

1. **Policy Inspection & Custom Rule Management (`GET /api/policies`, `POST /api/policies`)**: Implemented in Member 1 with baseline protection (`is_system_baseline=True` returns `403` on overwrite) and `ADMIN` RBAC, but **no UI tab or editor exists** (`NOT IMPLEMENTED` in UI, `API-VERIFIED` / `TEST-VERIFIED` in backend).
2. **7-Dimension Policy Breakdown (`dimensions` dict)**: Computed by `DeterministicPolicyEngine` (`WHO`, `WHAT`, `WHERE`, `WHY`, `HOW_MUCH`, `CONTEXT`, `APPROVAL`) and returned by `/api/agent/propose` and `/api/security-events`, but `_to_unified_event()` in `unified_v1.py:309-350` drops `dimensions_json`, so `IncidentDrawer.tsx` does not display the 7-dimension grid.
3. **Standalone Threat Scanner (`POST /api/v1/threat/scan`) & Incidents Endpoint (`GET /api/v1/incidents`) & Agent Task Lookup (`GET /api/v1/agent/tasks/{task_id}`)**: Present in `unified_v1.py`, unused by `api.ts`.
4. **Recovery Modal Fields (`review_notes`, `clean_context_id`, `allowed_tools`)**: Backend `RecoverSessionPayload` accepts custom `review_notes`, `clean_context_id`, and `allowed_tools`, whereas `IncidentDrawer.tsx` only exposes a single-click button sending a hardcoded `review_notes` string.
5. **Multiple External Sources & Rich Risk Signal Details**: `AgentConsole.tsx` allows attaching at most 1 external source and displays only `signal_id` and `severity` (omitting `description`, `matched_excerpt`, `detector_type`, and `AgentRunResult.provenance`).
6. **`git` Read-Only / Destructive Tool Controls**: No dedicated UI preset in `AgentConsole.tsx` (tested via Scenario 6 in `EvaluationPanel.tsx` and backend tests; `DeterministicDemoPlanner` also has no regex branch for `git` commands in `agent_module/orchestrator.py`).
7. **Automated `AuditTimeline` / `IncidentDrawer` Strike Counter Mismatch**: `IncidentDrawer.tsx:152` prints `STRIKES: {x}/3` even though unified ATEE suspends at Strike 2 (`SecurityFeed.tsx` and `AuditTimeline.tsx` correctly print `/2`).
8. **TypeScript Build Note**: Running `npm run build` in `member4-dashboard-audit-testing/frontend` compiled JSX/CSS cleanly (`12.1s`), then failed `tsc` typechecking on pre-existing `metricMotion` easing array inference (`number[]` vs `Easing`) at `src/components/MetricsStrip.tsx:36`. (`npm run dev` runs normally.)

