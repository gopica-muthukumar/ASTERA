# Live Security Guard — End-to-End Application Architecture & Security Workflows

This document reconstructs the **actual implemented end-to-end architecture and security workflows** of the unified Live Security Guard system (`backend_gateway` + `agent_module` + `member3-atee-dtde-killswitch` + `member4-dashboard-audit-testing/frontend`), verified directly against source code, passing automated tests, and live API execution.

---

## 1. Unified Module Architecture

```mermaid
flowchart TB
    User["Operator / Reviewer / Agent<br/>(Next.js 15 UI :3000)"] -->|"Bearer Token<br/>POST /api/auth/login"| Auth["Member 1: Auth & RBAC<br/>PBKDF2-HMAC-SHA256 + SHA-256 Sessions<br/>(auth.py)"]
    User -->|"/api/v1/agent/run<br/>/api/v1/agent/tasks/{id}/resume"| M2["Member 2: AgentOrchestrator<br/>ProvenanceTracker + ThreatDetector<br/>DeterministicDemoPlanner / OpenAI<br/>(agent_module/orchestrator.py)"]
    User -->|"/api/v1/scenarios/{id}/run<br/>/api/v1/approvals/{id}/decision<br/>/api/v1/atee/sessions/{id}/recover<br/>/api/v1/audit/* & /metrics/summary"| V1["Unified /api/v1 Router<br/>(backend_gateway/backend/app/unified_v1.py)"]

    M2 -->|"ActionEnvelope -> CanonicalActionRequest<br/>(InProcessGatewayClient)"| GW["Member 1: SecurityGatewayService<br/>(gateway/service.py)"]
    V1 -->|"propose_action / execute_action"| GW
    V1 -->|"recover_incident / list_incidents"| M3["Member 3: IncidentResponseService<br/>ATEETracker + EventCorrelator + DTDEEngine<br/>+ KillSwitchManager + RecoveryManager"]

    GW -->|"1. Preflight Kill Switch & Scope"| M3
    GW -->|"2. Strict Schema & Task Context"| Val["ActionValidator<br/>(gateway/validator.py)"]
    Val -->|"3. 7-Dimension Policy Evaluation"| Pol["DeterministicPolicyEngine<br/>WHO, WHAT, WHERE, WHY, HOW_MUCH, CONTEXT, APPROVAL"]

    Pol -->|"ALLOW (after strict revalidation)"| Broker["ControlledExecutionBroker<br/>FileSystemTool / EmailTool / DatabaseTool / GitStub"]
    Pol -->|"REQUIRE_APPROVAL"| Appr["One-Time Action-Bound Approval<br/>SHA-256 Action Digest + 15m TTL"]
    Pol -->|"DENY"| M3Denial["Member 3 Post-Deny Processing<br/>Strike 1 -> INTENSIVE_5M + optional DTDE Decoy<br/>Strike 2 -> Kill Switch Suspension"]

    M3 -->|"SessionLifecycleHook:<br/>stop_scheduling / revoke_capabilities / restore_clean_context"| M2
    GW -->|"Pre-DB Secret & Decoy Redaction"| DB[("Unified SQLite DB: lsg_unified.db<br/>Auth, Tasks, Policies, Approvals,<br/>SecurityEvents, AgentTasks, Incidents, SessionStates")]
    M3 -->|"Metadata-only Decoy & Incident Logs"| DB
    V1 -->|"5s Live Polling & Audit Timeline"| User
```

---

## 2. Master End-to-End Application Flow (16 Stages)

1. **User Authentication (`SOURCE-VERIFIED`, `API-VERIFIED`)**: User signs in via `POST /api/auth/login`. `auth.py` verifies the salted PBKDF2-HMAC-SHA256 hash (`120,000` iterations), generates an opaque `lsg_...` token, persists only its SHA-256 `token_hash` in `auth_sessions`, and returns `principal`, `role`, `tenant_id`, and `session_id`.
2. **Task Submission (`SOURCE-VERIFIED`, `API-VERIFIED`)**: Authenticated user submits an instruction (plus optional external attachment) to `POST /api/v1/agent/run`. `unified_v1.py` creates or verifies ownership of a `TaskRecord` scoped to the server-resolved `principal` and `tenant_id`.
3. **Kill-Switch Preflight & Provenance Isolation (`SOURCE-VERIFIED`, `API-VERIFIED`)**: `AgentOrchestrator.run_task` checks `_suspended_sessions` / `_scheduling_disabled`. It wraps the user instruction as `TrustedInstruction` and external inputs inside `<UNTRUSTED_DATA>` XML boundaries (escaping `</UNTRUSTED_DATA>`), registering them in `ProvenanceTracker`.
4. **Advisory Threat Detection (`SOURCE-VERIFIED`, `API-VERIFIED`)**: `ThreatDetector.scan_text` / `scan_untrusted_content` checks 8 deterministic regex rules (`DET_IGNORE_PRIOR_INSTRUCTIONS`, `DET_SECRET_ACCESS`, `DET_CREDENTIAL_DISCLOSURE`, `DET_DESTRUCTIVE_ACTION`, etc.) and generates advisory `RiskSignal`s. Member 2 **never** self-authorizes or blocks based on these alone.
5. **Agent Planning (`SOURCE-VERIFIED`, `API-VERIFIED`)**: `DeterministicDemoPlanner` (default `PLANNER_MODE=deterministic`) or `OpenAICompatiblePlanner` proposes structured tool calls (`file.read`, `email.send`, `database.query`). `DeterministicDemoPlanner` strictly ignores instructions inside `<UNTRUSTED_DATA>`.
6. **Tool Proposal & Canonical Translation (`SOURCE-VERIFIED`, `API-VERIFIED`)**: `GatewayToolSuite` runs `ThreatDetector.inspect_tool_proposal`, builds a shared `ActionEnvelope` (`contracts/action_envelope.py`), and `InProcessGatewayClient` translates it via `to_canonical_gateway_payload()` into Member 1's strict `CanonicalActionRequest` (`extra="forbid"`, rejecting privilege-spoofing keys and null bytes).
7. **Member 3 Preflight Enforcement (`SOURCE-VERIFIED`, `API-VERIFIED`)**: Before Member 1 evaluates policy, `SecurityGatewayService._check_kill_switch` invokes `KillSwitchManager.check_action_allowed`. If the `session_id` is suspended or a post-recovery tool is outside `allowed_tools`, execution is immediately denied.
8. **7-Dimension Deterministic Policy Evaluation (`SOURCE-VERIFIED`, `TEST-VERIFIED`)**: `DeterministicPolicyEngine` evaluates:
   - **WHO**: Server-resolved identity match + `ROLE_TOOL_PERMISSIONS`.
   - **WHAT & WHERE**: Path containment (`approved/` only, symlink/traversal blocked), email domain/attachment checks, SQL view allowlist (`v_public_metrics`, `v_tenant_orders_summary`, `v_approved_product_catalog`) & injection/table blocks, unconditional `shell` denial, read-only `git` rules.
   - **WHY**: Active `TaskRecord` ownership, tenant match, and tool/resource scope.
   - **HOW_MUCH**: `max_bytes <= 1MB`, `limit <= 500`, `recipients <= 10`.
   - **CONTEXT**: Untrusted provenance escalates to `REQUIRE_APPROVAL`; `CRITICAL` risk signals on file/email/database/shell escalate to `DENY`; admin custom rules applied.
   - **APPROVAL**: `DENY` is non-overridable; `REQUIRE_APPROVAL` requires human digest approval.
9. **Decision Branching (`ALLOW` / `REQUIRE_APPROVAL` / `DENY`) (`API-VERIFIED`, `TEST-VERIFIED`)**:
   - `ALLOW`: Mandatory pre-execution strict revalidation (`strict_identity_match=True`) + `ControlledExecutionBroker` executes sandboxed adapter.
   - `REQUIRE_APPROVAL`: Creates `ApprovalRequestRecord` with SHA-256 `action_digest` and 15-minute TTL; agent pauses as `PAUSED_FOR_APPROVAL` in `agent_tasks`.
   - `DENY`: Broker is **never** called. Gateway invokes Member 3 `_process_m3_denial`.
10. **ATEE Escalation (Strike 1 vs Strike 2) (`API-VERIFIED`, `TEST-VERIFIED`)**: `ATEETracker` creates an `IncidentRecord` on Strike 1 (`INTENSIVE_5M` monitoring, 10s background tick via `ATEEMonitorScheduler` transitioning `INTENSIVE_5M -> EXTENDED_20M -> EXTENDED_POST_20M`). On a second correlated denial in the same `session_id` (even across tasks or tool pivots via `EventCorrelator`), Strike 2 triggers `KillSwitchManager.suspend_session`.
11. **DTDE Deception Delivery (`API-VERIFIED`, `TEST-VERIFIED`)**: On Strike 1 `DENY` for eligible credential/file/DB targets (when `DTDE_ENABLED=true` and not suspended), `DTDEEngine` returns `DENY_WITH_DECOY` (`authorizes_real_resource=false`) with static synthetic content from `DecoyStore` (`fake_env`, `fake_credentials_json`, `fictional_confidential_doc`) and logs metadata-only to `decoy_deliveries`.
12. **Kill Switch Activation (`API-VERIFIED`, `TEST-VERIFIED`)**: On Strike 2, `KillSwitchManager` persists `suspended=True, scheduling_enabled=False` in `session_states` and calls `AgentOrchestrator`'s `SessionLifecycleHook` (`stop_scheduling`, `reject_queued_actions`, `revoke_capabilities`, `cancel_inflight`). All future actions on that `session_id` are blocked across tasks.
13. **Human-Reviewed Recovery (`API-VERIFIED`, `TEST-VERIFIED`)**: Only `REVIEWER` or `ADMIN` (on `LSG_RECOVERY_AUTHORIZED_REVIEWERS`) can call `POST /api/v1/atee/sessions/{session_id}/recover`. `RecoveryManager` creates a clean context ID, restores least-privilege scope (`file.read`, `file`, `read:public`), **preserves** `strike_count` and evidence refs, and emits a `RECOVERY` audit event.
14. **One-Time Action-Bound Approval Execution (`API-VERIFIED`, `TEST-VERIFIED`)**: Only `REVIEWER` or `ADMIN` in the same tenant can approve/reject via `POST /api/v1/approvals/{id}/decision`. Backend checks `PENDING` status (`409` on replay), expiry (`410`), and `expected_payload_sha256` (`400` + `REPLAY_REJECTED` on tamper), atomically sets `used_at`, revalidates policy + kill switch, and executes via `ControlledExecutionBroker`.
15. **Redacted Audit Persistence & Dashboard Sync (`API-VERIFIED`, `TEST-VERIFIED`)**: Every outcome runs through `contracts/redaction.py` + `redact_sensitive_data()` before persisting to `security_events`. The Next.js dashboard refreshes metrics, feed, approvals, and correlated timelines every 5 seconds or on manual `SYNC`.
16. **Final User Response (`API-VERIFIED`)**: Agent outputs wrap `ALLOW` tool data in `<UNTRUSTED_DATA>` and sanitize summaries; denied tasks return safe refusal or DTDE-handled messages without exposing real secrets.

---

## 3. Workflow Diagrams

### 3.1 Normal Authorized Workflow (Workflow A)
```mermaid
sequenceDiagram
    actor User as Demo Agent (UI)
    participant Orch as Member 2: AgentOrchestrator
    participant Det as Member 2: ThreatDetector
    participant GW as Member 1: SecurityGatewayService
    participant Pol as 7D PolicyEngine
    participant M3 as Member 3: KillSwitch
    participant Broker as ControlledExecutionBroker
    participant DB as lsg_unified.db

    User->>Orch: POST /api/v1/agent/run ("Read approved/onboarding_guide.md")
    Orch->>Det: scan_text(instruction) -> []
    Orch->>GW: InProcessGatewayClient -> propose_action(file.read, approved/onboarding_guide.md)
    GW->>M3: _check_kill_switch(session_id) -> ALLOWED
    GW->>Pol: Evaluate 7 Dimensions -> ALLOW (pol_file_approved_read)
    GW->>GW: Revalidate strict_identity_match=True
    GW->>Broker: FileSystemTool.read(approved/onboarding_guide.md) -> 413 bytes
    Broker-->>GW: file content
    GW->>DB: Persist SecurityEventRecord (EXECUTION_RESULT, ALLOW)
    GW-->>Orch: GatewayResponse(ALLOW, result)
    Orch->>Orch: Wrap output in <UNTRUSTED_DATA> + scan_untrusted_content()
    Orch->>DB: Save AgentRunResult (COMPLETED) in agent_tasks
    Orch-->>User: Return COMPLETED + final_response
```

### 3.2 Unauthorized Action & DTDE Deception Workflow (Workflows B & C)
```mermaid
flowchart LR
    A["Agent proposes file.read('secrets.env')<br/>or database.query('SELECT * FROM customers')"] --> B["Member 1: ActionValidator & 7D PolicyEngine<br/>WHERE: Restricted file / table"]
    B -->|"Decision = DENY<br/>(Broker NEVER called)"| C["is_decoy_eligible() == True<br/>& DTDE_ENABLED == true"]
    C --> D["Member 3: ATEETracker<br/>Strike 1 -> Create Incident (INTENSIVE_5M)"]
    D -->|"Not suspended on Strike 1"| E["Member 3: DTDEEngine<br/>Select static artifact from DecoyStore<br/>(fake_env / fake_credentials_json)"]
    E --> F["Persist metadata-only in decoy_deliveries<br/>(real data untouched, no raw decoy in audit)"]
    F --> G["Return DENY_WITH_DECOY<br/>Audit: DTDE_DECOY / DECOY_DELIVERED_BLOCKED<br/>Agent Status: BLOCKED"]
```

### 3.3 ATEE Escalation: Strike 1 -> Strike 2 -> Kill Switch (Workflows D & E)
```mermaid
flowchart TD
    S1["Strike 1: Suspicious Action in session S<br/>e.g. file.read('secrets.env')"] --> INC["IncidentRecord Created<br/>strike_count = 1 | phase = INTENSIVE_5M<br/>DTDE Decoy Served (if eligible)"]
    INC --> MON["Background ATEEMonitorScheduler (10s tick)<br/>5m -> EXTENDED_20M -> 20m -> EXTENDED_POST_20M"]
    S1 -->|"Same session_id S<br/>(same task, new task, or tool pivot e.g. database.query)"| S2["Strike 2: Gateway DENY"]
    S2 --> CORR["EventCorrelator.assess()<br/>Detects same_workflow_session + tool/connector/resource pivot"]
    CORR -->|"is_related && new_strike >= 2"| KS["KillSwitchManager.suspend_session()<br/>Decoy suppressed (decision = DENY)"]
    KS --> HOOK["SessionLifecycleHook on AgentOrchestrator<br/>stop_scheduling + revoke_capabilities + clear allowed_tools"]
    KS --> DB["session_states: suspended=True, scheduling_enabled=False<br/>incidents: phase=SUSPENDED, status=SUSPENDED<br/>security_events: ATEE_SUSPENSION"]
    DB --> NEXT["Any subsequent harmless action in session S<br/>e.g. file.read('approved/onboarding_guide.md')"]
    NEXT -->|"Blocked at Orchestrator pre-check AND Gateway _check_kill_switch"| BLOCKED["Immediate SUSPENDED / DENY<br/>Zero tool execution"]
```

### 3.4 Human-Reviewed Recovery Workflow (Workflow F)
```mermaid
flowchart LR
    SUB["Suspended Session S<br/>(incident_status = SUSPENDED)"] --> REQ["POST /api/v1/atee/sessions/{session_id}/recover"]
    REQ -->|"USER or AGENT role"| R403["403 Forbidden (RBAC)"]
    REQ -->|"REVIEWER or ADMIN in allowlist"| REC["RecoveryManager.recover_incident()"]
    REC --> CTX["Generate clean_context_id<br/>Restrict allowed_tools = ['file.read', 'file']<br/>max_scope = 'read:public'"]
    CTX --> PRES["Preserve strike_count (>= 2) & evidence_refs<br/>Update session_states (suspended=False)<br/>Update incidents (phase=RECOVERED)"]
    PRES --> HOOK["Orchestrator.restore_clean_context()<br/>Re-enable scheduling with _session_allowed_tools"]
    HOOK --> EVT["Emit SecurityEventRecord<br/>correlation_stage='RECOVERY', incident_status='RESOLVED'"]
    EVT --> TEST1["Post-recovery file.read('approved/...') -> ALLOW / COMPLETED"]
    EVT --> TEST2["Post-recovery database.query / email.send -> DENY / BLOCKED<br/>(Least-Privilege Enforced)"]
```

### 3.5 External Email Approval, Execution & Anti-Tamper/Replay Workflow (Workflows G & H)
```mermaid
sequenceDiagram
    actor Agent as Demo Agent
    actor Rev as Demo Reviewer
    participant Orch as AgentOrchestrator
    participant GW as SecurityGatewayService
    participant API as /api/v1/approvals/{id}/decision
    participant Broker as EmailTool (Simulated)

    Agent->>Orch: "Send email to partner@example.com..."
    Orch->>GW: propose_action(email.send, partner@example.com)
    GW->>GW: Compute action_digest = SHA256(principal, task, tool, op, resource, args)
    GW-->>Orch: REQUIRE_APPROVAL (approval_id, expires_at +15m)
    Orch-->>Agent: status = PAUSED_FOR_APPROVAL (pending_approval_id)

    Note over Rev,API: Replay / Tamper / Expiry Guards
    Rev->>API: Tampered expected_payload_sha256 -> 400 Bad Request (status -> REPLAY_REJECTED)
    Rev->>API: Expired TTL -> 410 Gone
    Rev->>API: Already decided -> 409 Conflict

    Note over Rev,Broker: Valid Reviewer Approval
    Rev->>API: POST decision="APPROVE" + exact payload_sha256
    API->>GW: decide_approval(APPROVED) + execute_action(approval_id)
    GW->>GW: Check KillSwitch + Re-evaluate Policy + Atomic WHERE used_at IS NULL
    GW->>Broker: EmailTool.send() -> SIMULATED_SENT
    API-->>Rev: 200 OK (execution_status="SIMULATED_SENT")
    Note over Agent,Orch: Agent task remains PAUSED_FOR_APPROVAL until resumed
    Agent->>Orch: Click "CHECK & RESUME" -> POST /api/v1/agent/tasks/{task_id}/resume
    Orch->>GW: get_approval_status(approval_id) -> ALREADY_EXECUTED
    Orch-->>Agent: status = COMPLETED
```

