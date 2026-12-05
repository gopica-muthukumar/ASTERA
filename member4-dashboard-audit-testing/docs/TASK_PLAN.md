# Member 04 — Ordered Task Plan, Module Boundaries & Assumptions

## 1. Understanding of Assigned Module
Member 04 owns the **operator-facing Dashboard, Audit Trail & Persistence Coordination, Approval Inbox UI, Secret Redaction, and Automated Evaluation Suite** for *Live Security Guard for AI Assistants & Tools*.

- **Does NOT** build a competing policy authorization engine (Member 1) or independent approval authority.
- **Does NOT** build agent workflows (Member 2) or ATEE/DTDE decision logic (Member 3).
- Integrates strictly via agreed Pydantic models (`backend/app/models/contracts.py`) and protocol interfaces (`backend/app/interfaces/modules.py`), using clearly marked local stubs (`backend/app/mocks/member_stubs.py`) until Members 1–3 merge.

## 2. Ordered Task List
1. **Shared Contracts & Redaction Layer**: Define canonical `ActionEnvelope`, `AuditEventCreate/Record`, `ApprovalRequestRecord`, `ATEEState`, `DTDEState`, and secret/decoy redaction utilities (`backend/app/security/redaction.py`).
2. **PostgreSQL-Ready SQLite Persistence**: Implement SQLAlchemy 2.0 ORM tables (`audit_events`, `approvals`) and `SQLAlchemyAuditRepository` storing UTC timestamps and redacted arguments only.
3. **Backend Approval & Audit Services**: Implement `AuditService` (correlation timeline + latency metrics) and `ApprovalService` (TTL expiry, anti-replay, SHA-256 payload integrity binding).
4. **Module Interface Stubs & Synthetic Fixtures**: Expose `PolicyEngineProtocol`, `AgentToolGatewayProtocol`, `ATEEDTDEServiceProtocol` with synthetic 8-scenario attack + benign fixtures.
5. **Operator Dashboard (Next.js)**: Build responsive Cool Steel Grey (`#929DA7`) / Midnight Coral (`#17191C`) / Vibrant Coral Orange (`#FF4B32`) dashboard with live feed, warning detail drawer, backend-wired approval modal, correlated audit timeline, and interactive scenario runner.
6. **Automated Tests & Evaluation Suite**: Verify redaction, approval replay/expiry/tampering rejection, timeline/ATEE/DTDE visibility, and all 8 attack scenarios; generate measured evaluation report.

## 3. Dependencies & Interfaces with Members 1, 2, 3
- **Member 1 (Policy Engine)**: `PolicyEngineProtocol.evaluate_action(ActionEnvelope) -> PolicyEvaluationResult`
- **Member 2 (Agent Workflow)**: `AgentToolGatewayProtocol.execute_simulated_tool(ActionEnvelope, approved=bool) -> str`
- **Member 3 (ATEE/DTDE)**: `ATEEDTDEServiceProtocol.process_decision(ActionEnvelope, PolicyEvaluationResult) -> (ATEEState, DTDEState)` and `recover_session(session_id, operator_principal) -> ATEEState`
- **Inbound Audit Ingestion**: `POST /api/v1/audit/events` accepts `AuditEventCreate` from any backend module and enforces pre-persistence redaction.

## 4. Assumptions
- No pre-existing shared repository was open in the workspace, so this module was created in a standalone Git-ready directory (`live-security-guard`) on branch `feature/member-4-dashboard-audit-testing` for clean PR integration.
- All tools, workspaces, mailboxes, and databases are 100% synthetic; no real credentials or external endpoints are contacted.
