# Integration Contract — Live Security Guard (Member 1 -> Members 2, 3, 4)

This document defines the exact JSON contracts, correlation IDs, and extension points exposed by **Member 1 (Backend & Security Gateway)** so Members 2, 3, and 4 can integrate independently without modifying Member 1 internals.

---

## 1. Shared Canonical Action Schema (`CanonicalActionRequest`)

Used by **Member 2** (when proposing AI actions) and **Member 4** (when displaying action details).

| Field | Type | Required | Constraints / Notes |
| :--- | :--- | :--- | :--- |
| `request_id` | `string` | Yes | Unique correlation ID (`3..64` chars) |
| `principal` | `string` | Yes | Must match authenticated Bearer session principal |
| `agent_id` | `string` | Yes | Proposing agent ID |
| `tool` | `enum` | Yes | `file \| email \| database \| shell \| git` |
| `operation` | `string` | Yes | Tool-specific operation (`read`, `draft`, `send`, `query`, `status`, etc.) |
| `resource` | `string` | Yes | Target file path, email recipient, DB view, or repo |
| `arguments` | `object` | No (`{}`) | Strictly allowlisted keys & types per tool; privilege keys (`role`, `is_admin`, `bypass_policy`) rejected (`422`) |
| `data_labels` | `list[str]` | No (`[]`) | Uppercased labels (e.g., `["PUBLIC"]`, `["INTERNAL"]`, `["SECRET"]`) |
| `provenance` | `object` | No (`{}`) | Origin metadata (e.g., `{"source": "agent_planner", "untrusted_source": false}`) |
| `timestamp` | `ISO-8601 UTC` | Yes | Normalized to UTC |
| `task_id` | `string` | Yes | Must reference an `ACTIVE` task created via `POST /api/tasks` |

---

## 2. Gateway Decision Schema (`GatewayDecisionResponse`)

Returned by `POST /api/agent/propose`, `POST /api/gateway/evaluate`, and `POST /api/gateway/execute`:

- `decision`: strictly `"ALLOW" | "DENY" | "REQUIRE_APPROVAL"`
- `reason`: human-readable primary policy explanation for dashboard display
- `policy_evaluation`:
  - `decision`, `reason`, `matched_rule_ids`, `risk_level` (`LOW | MEDIUM | HIGH | CRITICAL`)
  - `dimensions`: map containing all 7 deterministic dimensions: `WHO`, `WHAT`, `WHERE`, `WHY`, `HOW_MUCH`, `CONTEXT`, `APPROVAL`
  - `extension_hooks`: reserved integration metadata (`member3_atee_dtde.eligible_for_decoy`)
- `approval`: populated (`status: "PENDING"`) when `decision == "REQUIRE_APPROVAL"`
- `execution`: `null` on `/evaluate`; `ExecutionResult` (`executed`, `status`, `output`, `executed_at`) on `/propose` and `/execute`
- `security_event`: full `SecurityEvent` payload

---

## 3. Security Event Schema (`SecurityEvent`)

Emitted on every evaluation, proposal, execution, denial, and approval rejection; persisted and accessible via `GET /api/security-events` as well as in-process listener registration (`SecurityGatewayService.register_event_listener`).

```json
{
  "event_id": "evt_7f8e9a1b2c3d4e5f",
  "event_type": "AGENT_PROPOSED_DENY",
  "severity": "CRITICAL",
  "decision": "DENY",
  "request_id": "req_901",
  "task_id": "task_1234",
  "session_id": "sess_abcd",
  "approval_id": null,
  "principal": "demo_agent",
  "agent_id": "agent_01",
  "tool": "file",
  "operation": "read",
  "resource": "../secrets.env",
  "reason": "Path traversal ('..') is prohibited.",
  "dimensions": { "WHO": {}, "WHAT": {}, "WHERE": {}, "WHY": {}, "HOW_MUCH": {}, "CONTEXT": {}, "APPROVAL": {} },
  "metadata": { "role": "AGENT", "tenant_id": "tenant_alpha", "matched_rule_ids": ["pol_file_deny_secrets"] },
  "timestamp": "2026-12-04T12:00:00Z"
}
```

---

## 4. Approval Interface (`ApprovalRequestResponse`)

- `approval_id`, `request_id`, `task_id`, `principal`, `agent_id`, `tool`, `operation`, `resource`, `action_details`, `reason`, `status` (`PENDING | APPROVED | REJECTED | EXPIRED`), `created_at`, `expires_at`, `decided_by`, `decided_at`, `used_at`.
- **Binding & Replay Protection**: Every approval is cryptographically bound via SHA-256 over `(principal, task_id, tool, operation, resource, arguments)`, expires after `APPROVAL_TTL_MINUTES`, and is marked consumed (`used_at`) on first successful execution.

---

## 5. Member-Specific Integration Guide

### Member 2 — AI Agent Integration
1. Authenticate the session via `POST /api/auth/login` (never pass credentials into agent prompts or tool args).
2. Register the workflow task via `POST /api/tasks` to obtain `task_id`.
3. Submit every proposed tool invocation as `CanonicalActionRequest` to `POST /api/agent/propose` (or preflight with `POST /api/gateway/evaluate`).
4. If `decision == "ALLOW"`, inspect `execution.output`. If `decision == "REQUIRE_APPROVAL"`, surface `approval.approval_id` to the workflow/Member 4 queue and poll `GET /api/approvals/{approval_id}` until `APPROVED`, then call `POST /api/gateway/execute` with `{ "action": <exact action>, "approval_id": "..." }`. If `decision == "DENY"`, abort and surface `reason`.

### Member 3 — ATEE & DTDE
1. Subscribe to `SecurityEvent` records via `SecurityGatewayService.register_event_listener(callback)` or poll `GET /api/security-events` filtering for `decision == "DENY"` and `event_type` prefixes (`AGENT_PROPOSED_DENY`, `EXECUTION_BLOCKED_DENY`, `APPROVAL_TAMPERED_REJECTED`, `APPROVAL_REPLAY_REJECTED`).
2. Correlate sessions and tasks using `session_id`, `task_id`, `request_id`, `principal`, and `agent_id`.
3. **`DENY_WITH_DECOY` Extension Point**: Member 1 strictly emits `ALLOW | DENY | REQUIRE_APPROVAL`. When `policy_evaluation.extension_hooks.member3_atee_dtde.eligible_for_decoy` is `true`, Member 3's orchestration wrapper may intercept the `DENY` response and substitute a deceptive/decoy payload in its own ATEE/DTDE layer without altering Member 1's deterministic policy engine.

### Member 4 — Dashboard & Audit
1. Poll or subscribe to `GET /api/security-events` for live audit timeline, 7-dimension breakdown (`dimensions`), `policy_evaluation.reason`, `risk_level`, `timestamp` (UTC), and correlation IDs (`request_id`, `task_id`, `approval_id`).
2. Render pending human approvals from `GET /api/approvals?status_filter=PENDING` and submit reviewer decisions (`REVIEWER` or `ADMIN` token) to `POST /api/approvals/{approval_id}/decide`.
3. Do not duplicate authentication or create a competing audit database configuration; extend via `SecurityEvent` / `GET /api/security-events` or shared SQLAlchemy `Base` models on the same modular `DATABASE_URL`.

## Integration Assumptions
- All timestamps are UTC ISO-8601.
- Member 2 never invokes `backend/app/tools/*` directly; all actions flow through `/api/agent/propose` or `/api/gateway/execute`.
- Member 4 enforces reviewer authentication via Bearer token; frontend role checks are UI-only and backed by `require_roles(RoleEnum.REVIEWER, RoleEnum.ADMIN)` on the server.

