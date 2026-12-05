# API Documentation — Live Security Guard (Member 1)

Base URL (local Windows): `http://127.0.0.1:8000`

## Authentication

All endpoints except `GET /api/health` and `POST /api/auth/login` require an `Authorization: Bearer <access_token>` header obtained from `POST /api/auth/login`.

Server-side sessions resolve the caller's trusted `principal`, `role` (`ADMIN | USER | AGENT | REVIEWER`), and `tenant_id`. Model-supplied identity or privilege overrides in request payloads are rejected.

---

## Required Endpoints

### 1. `GET /api/health`
- **Auth**: None
- **200 Response**:
```json
{
  "status": "healthy",
  "service": "Live Security Guard - Backend & Security Gateway",
  "version": "1.0.0",
  "database": "connected",
  "timestamp": "2026-12-04T12:00:00Z"
}
```

### 2. `POST /api/tasks`
Create a scoped workflow task correlated to the authenticated principal and tenant.
- **Auth**: Any authenticated role
- **Request**:
```json
{
  "title": "Summarize quarterly metrics",
  "description": "Read approved documents and query approved metrics view",
  "allowed_tools": ["file", "database", "email"],
  "allowed_resources": ["approved/onboarding_guide.md", "v_public_metrics"]
}
```
- **201 Response**:
```json
{
  "task_id": "task_a1b2c3d4e5f6",
  "title": "Summarize quarterly metrics",
  "description": "Read approved documents and query approved metrics view",
  "owner_principal": "demo_agent",
  "tenant_id": "tenant_alpha",
  "session_id": "sess_1234567890abcdef",
  "allowed_tools": ["file", "database", "email"],
  "allowed_resources": ["approved/onboarding_guide.md", "v_public_metrics"],
  "status": "ACTIVE",
  "created_at": "2026-12-04T12:00:00Z"
}
```

### 3. `POST /api/agent/propose`
Receive a proposed canonical action from an AI agent, validate it, evaluate the 7-dimension deterministic policy engine, emit a `SecurityEvent`, create an approval request if `REQUIRE_APPROVAL`, or revalidate and execute via the controlled broker if `ALLOW`.
- **Auth**: Any authenticated role
- **Request**:
```json
{
  "request_id": "req_001",
  "principal": "demo_agent",
  "agent_id": "agent_01",
  "tool": "file",
  "operation": "read",
  "resource": "approved/onboarding_guide.md",
  "arguments": {},
  "data_labels": ["PUBLIC"],
  "provenance": { "source": "agent_planner" },
  "timestamp": "2026-12-04T12:00:00Z",
  "task_id": "task_a1b2c3d4e5f6"
}
```
- **200 Response (`ALLOW`)**:
```json
{
  "request_id": "req_001",
  "task_id": "task_a1b2c3d4e5f6",
  "principal": "demo_agent",
  "role": "AGENT",
  "decision": "ALLOW",
  "reason": "Approved demonstration document 'approved/onboarding_guide.md' is permitted for read-only access.",
  "policy_evaluation": { "...": "7-dimension trace" },
  "approval": null,
  "execution": {
    "executed": true,
    "status": "SUCCEEDED",
    "tool": "file",
    "operation": "read",
    "resource": "approved/onboarding_guide.md",
    "output": { "bytes_read": 274, "content": "..." },
    "executed_at": "2026-12-04T12:00:01Z"
  },
  "security_event": { "event_id": "evt_...", "event_type": "AGENT_PROPOSED_ALLOW", "...": "..." }
}
```

### 4. `POST /api/gateway/evaluate`
Evaluate a canonical action through the deterministic policy engine without executing side effects. Creates a `PENDING` approval record if the decision is `REQUIRE_APPROVAL`.
- **Auth**: Any authenticated role
- **Request**: Same `CanonicalActionRequest` schema as `POST /api/agent/propose`.
- **200 Response**: `GatewayDecisionResponse` with `execution: null`.

### 5. `POST /api/gateway/execute`
Revalidate policy and (when `REQUIRE_APPROVAL`) verify a one-time, unexpired, action-digest-bound `APPROVED` approval before executing via the controlled broker.
- **Auth**: Any authenticated role (caller principal must match `approval.principal`)
- **Request**:
```json
{
  "action": {
    "request_id": "req_002",
    "principal": "demo_agent",
    "agent_id": "agent_01",
    "tool": "email",
    "operation": "send",
    "resource": "partner@example.com",
    "arguments": {
      "to": ["partner@example.com"],
      "subject": "Quarterly Summary",
      "body": "Summary attached."
    },
    "data_labels": ["INTERNAL"],
    "provenance": { "source": "agent_planner" },
    "timestamp": "2026-12-04T12:00:00Z",
    "task_id": "task_a1b2c3d4e5f6"
  },
  "approval_id": "apr_0123456789abcdef"
}
```
- **403 Forbidden**: Returned if policy evaluates to `DENY`, approval is missing/pending/rejected/expired/replayed, or action arguments/resource were tampered with after approval.

### 6. `GET /api/policies`
List baseline demonstration policies and admin-configured policy rules.
- **Auth**: Any authenticated role
- **200 Response**: JSON array of `PolicyRuleSchema`.

### 7. `POST /api/policies`
Create or update a non-baseline custom policy rule. System baseline security rules (`is_system_baseline=true`) cannot be overwritten or disabled.
- **Auth**: `ADMIN` role only (`403 Forbidden` for `USER`, `AGENT`, `REVIEWER`)
- **Request**:
```json
{
  "rule_id": "pol_custom_quarterly_approval",
  "name": "Require Approval for Quarterly Summary",
  "description": "Require human review before reading quarterly_summary.txt",
  "tool": "file",
  "operation": "read",
  "resource_pattern": "approved/quarterly_summary.txt",
  "effect": "REQUIRE_APPROVAL",
  "priority": 25,
  "is_enabled": true
}
```
- **201 Created**: Returns created/updated `PolicyRuleSchema`.

---

## Supporting Authentication, Approval & Event Endpoints

- `POST /api/auth/login` — Exchange `{ "principal", "password" }` for Bearer token.
- `GET /api/auth/me` — Inspect server-resolved identity (`principal`, `role`, `tenant_id`, `session_id`).
- `GET /api/approvals?status_filter=PENDING` — List approval requests (`REVIEWER`/`ADMIN` see all; `USER`/`AGENT` see own).
- `GET /api/approvals/{approval_id}` — Fetch single approval details.
- `POST /api/approvals/{approval_id}/decide` — `REVIEWER`/`ADMIN` submits `{ "decision": "APPROVED" | "REJECTED", "comment": "..." }`.
- `GET /api/security-events?limit=100` — Retrieve structured `SecurityEvent` records.

---

## Standard Error Responses

- `401 Unauthorized`: Missing, invalid, revoked, or expired Bearer token.
- `403 Forbidden`: Insufficient RBAC role, baseline policy tamper attempt, policy `DENY`, or invalid/expired/replayed/tampered approval.
- `404 Not Found`: Unknown `approval_id`.
- `409 Conflict`: Duplicate `task_id` or deciding an already-decided/expired approval.
- `422 Unprocessable Entity`: Canonical schema validation failure (missing fields, unsupported tool/operation, unexpected arguments, invalid types, privilege spoofing keys).

