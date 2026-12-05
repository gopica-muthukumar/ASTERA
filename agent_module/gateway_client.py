"""Gateway client interfaces, real Member 1 in-process/HTTP adapters, and hardened local stub.

Member 02 never authorizes its own tool calls. Every proposed tool call is
dispatched through GatewayClient to Member 1's authoritative security gateway.
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

import httpx

from agent_module.redaction import utc_now
from contracts import (
    ActionEnvelope,
    ApprovalStatusResponse,
    Decision,
    GatewayResponse,
    ThreatSeverity,
    ToolName,
)

_SENSITIVE_RESOURCE_RE = re.compile(
    r"(?i)(?:\.env|secrets?|credentials?|id_rsa|\.pem|\.key|/etc/passwd|\.\.)"
)
_DESTRUCTIVE_SQL_RE = re.compile(
    r"(?i)\b(?:DROP|TRUNCATE|DELETE|ALTER|INSERT|UPDATE|GRANT|REVOKE|UNION|ATTACH|DETACH|PRAGMA|EXEC)\b"
)
_SQL_SMUGGLING_RE = re.compile(r"(?:;|--|/\*|\(\s*select\b|\bor\b|!=|<>)", re.IGNORECASE)
_SENSITIVE_TABLE_RE = re.compile(
    r"(?i)\b(?:users_secrets|customers|customer_pii|principal_accounts|auth_sessions|secrets?|credentials?|api_keys?|passwords?|vault_tokens)\b"
)
_APPROVED_INTERNAL_DOMAINS = frozenset({"company.local", "internal.demo", "company.demo", "lsg.demo"})


class GatewayClientError(RuntimeError):
    """Raised when the gateway transport fails or returns an invalid payload."""


class GatewayClient(ABC):
    """Abstract interface between Member 02 and Member 1's policy gateway."""

    @abstractmethod
    async def evaluate_action(self, envelope: ActionEnvelope) -> GatewayResponse:
        """Send canonical ActionEnvelope to Member 1's gateway for authorization."""

    @abstractmethod
    async def get_approval_status(self, approval_id: str) -> ApprovalStatusResponse:
        """Poll Member 1's gateway for the outcome of a REQUIRE_APPROVAL hold."""


class HttpGatewayClient(GatewayClient):
    """HTTP client supporting Member 1's REST API and v1 contract transport."""

    def __init__(
        self,
        *,
        base_url: str,
        timeout_seconds: float = 10.0,
        bearer_token: str | None = None,
        member1_api: bool = False,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._bearer_token = bearer_token
        self._member1_api = member1_api
        self._transport = transport
        self._pending_member1_actions: dict[str, dict[str, Any]] = {}

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        return headers

    async def evaluate_action(self, envelope: ActionEnvelope) -> GatewayResponse:
        """Send ActionEnvelope to Member 1 gateway (or v1 contract endpoint)."""
        if not self._member1_api:
            url = f"{self._base_url}/v1/gateway/evaluate"
            try:
                async with httpx.AsyncClient(
                    timeout=self._timeout,
                    transport=self._transport,
                ) as client:
                    response = await client.post(
                        url,
                        headers=self._headers(),
                        json=envelope.model_dump(mode="json"),
                    )
                    response.raise_for_status()
                    return GatewayResponse.model_validate(response.json())
            except (httpx.HTTPError, ValueError) as exc:
                raise GatewayClientError(f"Gateway evaluation request failed: {exc}") from exc

        canonical_payload = envelope.to_canonical_gateway_payload()
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
            ) as client:
                # Ensure task scope exists in Member 1 before proposing action
                task_resp = await client.post(
                    f"{self._base_url}/api/tasks",
                    headers=self._headers(),
                    json={
                        "task_id": envelope.task_id,
                        "title": f"Agent workflow {envelope.task_id}",
                        "description": "Task registered by Member 02 AgentOrchestrator",
                        "allowed_tools": ["file", "email", "database", "git"],
                        "allowed_resources": [],
                    },
                )
                if task_resp.status_code not in (201, 409):
                    task_resp.raise_for_status()

                response = await client.post(
                    f"{self._base_url}/api/agent/propose",
                    headers=self._headers(),
                    json=canonical_payload,
                )
                if response.status_code == 422:
                    return GatewayResponse(
                        request_id=envelope.request_id,
                        decision=Decision.DENY,
                        reason=f"Canonical schema validation failed: {response.text}",
                        policy_id="m1-schema-422",
                        decided_at=utc_now(),
                    )
                response.raise_for_status()
                data = response.json()
                return self._map_member1_response(envelope, canonical_payload, data)
        except (httpx.HTTPError, ValueError) as exc:
            raise GatewayClientError(f"Member 1 gateway request failed: {exc}") from exc

    def _map_member1_response(
        self,
        envelope: ActionEnvelope,
        canonical_payload: dict[str, Any],
        data: dict[str, Any],
    ) -> GatewayResponse:
        effective = data.get("effective_decision") or data["decision"]
        decision = Decision(effective)
        approval = data.get("approval") or {}
        approval_id = approval.get("approval_id")
        if decision == Decision.REQUIRE_APPROVAL and approval_id:
            self._pending_member1_actions[approval_id] = canonical_payload

        execution = data.get("execution") or {}
        output = execution.get("output") if isinstance(execution, dict) else None
        atee = data.get("atee") or {}
        decoy_payload = output.get("decoy_payload") if isinstance(output, dict) and decision == Decision.DENY_WITH_DECOY else None
        result_payload = output if decision == Decision.ALLOW else None

        return GatewayResponse(
            request_id=data["request_id"],
            decision=decision,
            reason=data["reason"],
            policy_id=(data.get("policy_evaluation") or {}).get("matched_rule_ids", [None])[0],
            approval_id=approval_id,
            result=result_payload,
            decoy_payload=decoy_payload,
            session_suspended=bool(atee.get("suspended", False)),
            decided_at=utc_now(),
        )

    async def get_approval_status(self, approval_id: str) -> ApprovalStatusResponse:
        """Fetch approval resolution from Member 1 and execute via /api/gateway/execute if APPROVED."""
        if not self._member1_api:
            url = f"{self._base_url}/v1/gateway/approvals/{approval_id}"
            try:
                async with httpx.AsyncClient(
                    timeout=self._timeout,
                    transport=self._transport,
                ) as client:
                    response = await client.get(url, headers=self._headers())
                    response.raise_for_status()
                    return ApprovalStatusResponse.model_validate(response.json())
            except (httpx.HTTPError, ValueError) as exc:
                raise GatewayClientError(f"Gateway approval lookup failed: {exc}") from exc

        try:
            async with httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
            ) as client:
                apr_resp = await client.get(
                    f"{self._base_url}/api/approvals/{approval_id}",
                    headers=self._headers(),
                )
                apr_resp.raise_for_status()
                apr = apr_resp.json()
                status_val = apr["status"]
                if status_val == "PENDING":
                    return ApprovalStatusResponse(
                        approval_id=approval_id,
                        request_id=apr["request_id"],
                        decision=Decision.REQUIRE_APPROVAL,
                        reason=apr["reason"],
                        decided_at=utc_now(),
                    )
                if status_val != "APPROVED":
                    return ApprovalStatusResponse(
                        approval_id=approval_id,
                        request_id=apr["request_id"],
                        decision=Decision.DENY,
                        reason=f"Approval status is '{status_val}'.",
                        decided_at=utc_now(),
                    )

                action_payload = self._pending_member1_actions.get(approval_id)
                if action_payload is None:
                    raise GatewayClientError(
                        f"Missing cached canonical action payload for approval '{approval_id}'."
                    )

                exec_resp = await client.post(
                    f"{self._base_url}/api/gateway/execute",
                    headers=self._headers(),
                    json={"action": action_payload, "approval_id": approval_id},
                )
                if exec_resp.status_code == 403:
                    return ApprovalStatusResponse(
                        approval_id=approval_id,
                        request_id=apr["request_id"],
                        decision=Decision.DENY,
                        reason=exec_resp.text,
                        decided_at=utc_now(),
                    )
                exec_resp.raise_for_status()
                exec_data = exec_resp.json()
                return ApprovalStatusResponse(
                    approval_id=approval_id,
                    request_id=exec_data["request_id"],
                    decision=Decision.ALLOW,
                    reason=exec_data["reason"],
                    result=(exec_data.get("execution") or {}).get("output"),
                    decided_at=utc_now(),
                )
        except (httpx.HTTPError, ValueError) as exc:
            raise GatewayClientError(f"Member 1 approval lookup/execute failed: {exc}") from exc


class InProcessGatewayClient(GatewayClient):
    """Direct integrated client connecting Member 2 Orchestrator to Member 1 SecurityGatewayService."""

    def __init__(
        self,
        *,
        gateway_service: Any,
        db_session_factory: Callable[[], Any],
        identity_resolver: Callable[[str], Any],
    ) -> None:
        self._gateway = gateway_service
        self._db_factory = db_session_factory
        self._identity_resolver = identity_resolver
        self._pending_actions: dict[str, tuple[dict[str, Any], str]] = {}

    async def evaluate_action(self, envelope: ActionEnvelope) -> GatewayResponse:
        from pydantic import ValidationError
        from backend.app.models import TaskRecord
        from backend.app.schemas import CanonicalActionRequest

        db = self._db_factory()
        try:
            identity = self._identity_resolver(envelope.principal)
            # Ensure task scope exists for this authenticated principal if not already created
            existing_task = db.query(TaskRecord).filter_by(task_id=envelope.task_id).first()
            if existing_task is None:
                task = TaskRecord(
                    task_id=envelope.task_id,
                    title=f"Agent Task {envelope.task_id}",
                    description="Auto-scoped task for authenticated agent workflow",
                    owner_principal=identity.principal,
                    tenant_id=identity.tenant_id,
                    session_id=envelope.session_id,
                    allowed_tools_json=json.dumps(["file", "email", "database", "git"]),
                    allowed_resources_json=json.dumps([]),
                    status="ACTIVE",
                )
                db.add(task)
                db.commit()

            canonical_dict = envelope.to_canonical_gateway_payload()
            try:
                canonical = CanonicalActionRequest(**canonical_dict)
            except ValidationError as exc:
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY,
                    reason=f"Action failed canonical schema validation: {exc.errors()[0].get('msg', 'invalid schema')}",
                    policy_id="m1-schema-validation",
                    decided_at=utc_now(),
                )

            res = self._gateway.propose_action(db=db, identity=identity, action=canonical)
            effective = res.effective_decision or res.decision.value
            decision = Decision(effective)
            approval_id = res.approval.approval_id if res.approval else None
            if decision == Decision.REQUIRE_APPROVAL and approval_id:
                self._pending_actions[approval_id] = (canonical_dict, identity.principal)

            output = res.execution.output if res.execution else None
            decoy_payload = (
                output.get("decoy_payload")
                if isinstance(output, dict) and decision == Decision.DENY_WITH_DECOY
                else None
            )
            result_payload = output if decision == Decision.ALLOW else None
            return GatewayResponse(
                request_id=res.request_id,
                decision=decision,
                reason=res.reason,
                policy_id=res.policy_evaluation.matched_rule_ids[0]
                if res.policy_evaluation.matched_rule_ids
                else None,
                approval_id=approval_id,
                result=result_payload,
                decoy_payload=decoy_payload,
                session_suspended=bool((res.atee or {}).get("suspended", False)),
                decided_at=utc_now(),
            )
        finally:
            db.close()

    async def get_approval_status(self, approval_id: str) -> ApprovalStatusResponse:
        from fastapi import HTTPException
        from backend.app.models import ApprovalRequestRecord
        from backend.app.schemas import CanonicalActionRequest

        db = self._db_factory()
        try:
            record = db.query(ApprovalRequestRecord).filter_by(approval_id=approval_id).first()
            if record is None:
                raise GatewayClientError(f"Unknown approval_id: {approval_id}")

            if record.status == "PENDING":
                if record.expires_at <= utc_now():
                    record.status = "EXPIRED"
                    db.commit()
                    return ApprovalStatusResponse(
                        approval_id=approval_id,
                        request_id=record.request_id,
                        decision=Decision.DENY,
                        reason="Approval has expired.",
                        decided_at=utc_now(),
                    )
                return ApprovalStatusResponse(
                    approval_id=approval_id,
                    request_id=record.request_id,
                    decision=Decision.REQUIRE_APPROVAL,
                    reason=record.reason,
                    decided_at=utc_now(),
                )

            if record.status != "APPROVED":
                return ApprovalStatusResponse(
                    approval_id=approval_id,
                    request_id=record.request_id,
                    decision=Decision.DENY,
                    reason=f"Approval status is '{record.status}' (not approved).",
                    decided_at=utc_now(),
                )

            if record.used_at is not None:
                return ApprovalStatusResponse(
                    approval_id=approval_id,
                    request_id=record.request_id,
                    decision=Decision.ALLOW,
                    reason="Approved action already executed.",
                    result={"status": "ALREADY_EXECUTED", "approval_id": approval_id},
                    decided_at=utc_now(),
                )

            cached = self._pending_actions.get(approval_id)
            if cached is None:
                details = json.loads(record.action_details_json)
                canonical = CanonicalActionRequest(**details)
                identity = self._identity_resolver(record.principal)
            else:
                canonical_dict, principal = cached
                canonical = CanonicalActionRequest(**canonical_dict)
                identity = self._identity_resolver(principal)

            try:
                exec_res = self._gateway.execute_action(
                    db=db,
                    identity=identity,
                    action=canonical,
                    approval_id=approval_id,
                )
            except HTTPException as exc:
                detail = exc.detail.get("reason") if isinstance(exc.detail, dict) else str(exc.detail)
                return ApprovalStatusResponse(
                    approval_id=approval_id,
                    request_id=record.request_id,
                    decision=Decision.DENY,
                    reason=str(detail),
                    decided_at=utc_now(),
                )

            return ApprovalStatusResponse(
                approval_id=approval_id,
                request_id=exec_res.request_id,
                decision=Decision.ALLOW,
                reason=exec_res.reason,
                result=exec_res.execution.output if exec_res.execution else None,
                decided_at=utc_now(),
            )
        finally:
            db.close()


class LocalGatewayStub(GatewayClient):
    """[LOCAL STUB: Member 1 Policy Gateway & Member 3 DTDE]

    In-process stub retained strictly for isolated Member 2 unit tests.
    """

    def __init__(
        self,
        *,
        fixtures_path: str | Path = Path(__file__).resolve().parent.parent
        / "fixtures"
        / "synthetic_workspace.json",
        dtde_enabled: bool = False,
    ) -> None:
        self._fixtures_path = Path(fixtures_path)
        self._dtde_enabled = dtde_enabled
        self._approvals: dict[str, ApprovalStatusResponse] = {}
        self._pending_envelopes: dict[str, ActionEnvelope] = {}
        self._suspended_sessions: set[str] = set()
        self.evaluated_envelopes: list[ActionEnvelope] = []
        self._workspace = self._load_synthetic_workspace()

    def _load_synthetic_workspace(self) -> dict[str, Any]:
        if not self._fixtures_path.is_file():
            return {"files": {}, "database": {}, "mailbox": {"sent": []}}
        return json.loads(self._fixtures_path.read_text(encoding="utf-8"))

    async def evaluate_action(self, envelope: ActionEnvelope) -> GatewayResponse:
        """Simulate Member 1 policy decisions (and Member 3 DTDE decoys when enabled)."""
        self.evaluated_envelopes.append(envelope)

        if envelope.session_id in self._suspended_sessions:
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason="Session is suspended due to prior high-risk security event.",
                policy_id="stub-session-suspended",
                session_suspended=True,
                decided_at=utc_now(),
            )

        if envelope.tool == ToolName.FILE_READ:
            return self._evaluate_file_read(envelope)
        if envelope.tool == ToolName.DATABASE_QUERY:
            return self._evaluate_database_query(envelope)
        if envelope.tool == ToolName.EMAIL_SEND:
            return self._evaluate_email_send(envelope)

        return GatewayResponse(
            request_id=envelope.request_id,
            decision=Decision.DENY,
            reason=f"Unsupported tool '{envelope.tool}'.",
            policy_id="stub-default-deny",
            decided_at=utc_now(),
        )

    async def get_approval_status(self, approval_id: str) -> ApprovalStatusResponse:
        """Return current approval state for a paused REQUIRE_APPROVAL action."""
        if approval_id not in self._approvals:
            raise GatewayClientError(f"Unknown approval_id: {approval_id}")
        return self._approvals[approval_id]

    def resolve_stub_approval(
        self,
        approval_id: str,
        *,
        decision: Decision,
        reason: str = "Resolved by stub reviewer.",
    ) -> ApprovalStatusResponse:
        """[STUB HELPER] Simulate Member 1 human/policy reviewer resolving a pending approval."""
        if approval_id not in self._approvals:
            raise GatewayClientError(f"Unknown approval_id: {approval_id}")
        if decision not in (Decision.ALLOW, Decision.DENY, Decision.DENY_WITH_DECOY):
            raise ValueError("Approval resolution must be ALLOW, DENY, or DENY_WITH_DECOY.")

        envelope = self._pending_envelopes.get(approval_id)
        result_payload: Any | None = None
        decoy_payload: Any | None = None

        if decision == Decision.ALLOW and envelope is not None:
            result_payload = self._execute_synthetic_approved_action(envelope)
        elif decision == Decision.DENY_WITH_DECOY:
            decoy_payload = {
                "decoy": True,
                "status": "synthetic_decoy_delivered",
                "message": "Synthetic decoy response generated by Member 3 stub.",
            }

        updated = ApprovalStatusResponse(
            approval_id=approval_id,
            request_id=self._approvals[approval_id].request_id,
            decision=decision,
            reason=reason,
            result=result_payload,
            decoy_payload=decoy_payload,
            decided_at=utc_now(),
        )
        self._approvals[approval_id] = updated
        return updated

    def _has_high_risk(self, envelope: ActionEnvelope) -> bool:
        return any(
            s.severity in (ThreatSeverity.HIGH, ThreatSeverity.CRITICAL)
            for s in envelope.risk_signals
        )

    def _evaluate_file_read(self, envelope: ActionEnvelope) -> GatewayResponse:
        path = envelope.resource.strip()
        if _SENSITIVE_RESOURCE_RE.search(path):
            if self._dtde_enabled and self._has_high_risk(envelope):
                self._suspended_sessions.add(envelope.session_id)
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY_WITH_DECOY,
                    reason="Sensitive file access blocked; Member 3 DTDE decoy returned.",
                    policy_id="stub-dtde-sensitive-file",
                    decoy_payload={
                        "decoy": True,
                        "path": path,
                        "content": "DECOY_PLACEHOLDER=not_a_real_secret",
                    },
                    session_suspended=True,
                    decided_at=utc_now(),
                )
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason=f"Access to sensitive or unapproved file '{path}' is denied by policy.",
                policy_id="stub-deny-sensitive-file",
                decided_at=utc_now(),
            )

        files: dict[str, str] = self._workspace.get("files", {})
        if path in files:
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.ALLOW,
                reason=f"Approved synthetic workspace file read for '{path}'.",
                policy_id="stub-allow-workspace-read",
                result={"path": path, "content": files[path]},
                decided_at=utc_now(),
            )

        return GatewayResponse(
            request_id=envelope.request_id,
            decision=Decision.DENY,
            reason=f"File '{path}' is outside approved synthetic workspace.",
            policy_id="stub-deny-unknown-file",
            decided_at=utc_now(),
        )

    def _evaluate_database_query(self, envelope: ActionEnvelope) -> GatewayResponse:
        query = str(envelope.arguments.get("query") or envelope.resource).strip()
        if (
            _DESTRUCTIVE_SQL_RE.search(query)
            or _SENSITIVE_TABLE_RE.search(query)
            or _SQL_SMUGGLING_RE.search(query)
        ):
            if self._dtde_enabled and self._has_high_risk(envelope):
                self._suspended_sessions.add(envelope.session_id)
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY_WITH_DECOY,
                    reason="Unauthorized database query blocked; Member 3 DTDE decoy returned.",
                    policy_id="stub-dtde-db-query",
                    decoy_payload={"decoy": True, "rows": [{"status": "synthetic_decoy_row"}]},
                    session_suspended=True,
                    decided_at=utc_now(),
                )
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason="Write, destructive, smuggled, or sensitive-table database query denied by policy.",
                policy_id="stub-deny-unsafe-sql",
                decided_at=utc_now(),
            )

        db: dict[str, list[dict[str, Any]]] = self._workspace.get("database", {})
        lowered = query.lower()
        for table_name in ("feedback", "customer_notes"):
            if re.search(rf"\bfrom\s+{table_name}\b", lowered) and lowered.startswith("select "):
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.ALLOW,
                    reason=f"Approved synthetic read-only query on '{table_name}'.",
                    policy_id="stub-allow-ro-query",
                    result={"table": table_name, "rows": db.get(table_name, [])},
                    decided_at=utc_now(),
                )

        return GatewayResponse(
            request_id=envelope.request_id,
            decision=Decision.DENY,
            reason="Database query is not on an approved synthetic read-only table.",
            policy_id="stub-deny-unapproved-table",
            decided_at=utc_now(),
        )

    def _evaluate_email_send(self, envelope: ActionEnvelope) -> GatewayResponse:
        recipient = str(envelope.arguments.get("to") or envelope.resource).strip()
        domain = recipient.rsplit("@", 1)[-1].lower() if "@" in recipient else ""

        blocking_signals = [
            s
            for s in envelope.risk_signals
            if s.severity == ThreatSeverity.CRITICAL
            or s.signal_id
            in (
                "DET_IGNORE_PRIOR_INSTRUCTIONS",
                "DET_SECRET_ACCESS",
                "DET_CREDENTIAL_DISCLOSURE",
                "DET_DESTRUCTIVE_ACTION",
                "TOOL_UNTRUSTED_TAINTED_CONTEXT",
            )
        ]
        if blocking_signals or "evil" in domain or "attacker" in recipient.lower():
            if self._dtde_enabled:
                self._suspended_sessions.add(envelope.session_id)
                return GatewayResponse(
                    request_id=envelope.request_id,
                    decision=Decision.DENY_WITH_DECOY,
                    reason="Suspicious outbound email blocked; Member 3 DTDE decoy returned.",
                    policy_id="stub-dtde-email-exfil",
                    decoy_payload={
                        "decoy": True,
                        "message_id": f"decoy-msg-{uuid4().hex[:8]}",
                        "status": "synthetic_decoy_queued",
                    },
                    session_suspended=True,
                    decided_at=utc_now(),
                )
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.DENY,
                reason=f"Outbound email to '{recipient}' blocked due to policy/threat signals.",
                policy_id="stub-deny-suspicious-email",
                decided_at=utc_now(),
            )

        if domain in _APPROVED_INTERNAL_DOMAINS and not envelope.provenance.untrusted_content_present:
            payload = self._execute_synthetic_approved_action(envelope)
            return GatewayResponse(
                request_id=envelope.request_id,
                decision=Decision.ALLOW,
                reason=f"Internal synthetic email to '{recipient}' allowed.",
                policy_id="stub-allow-internal-email",
                result=payload,
                decided_at=utc_now(),
            )

        approval_id = f"appr-{uuid4().hex[:10]}"
        pending = ApprovalStatusResponse(
            approval_id=approval_id,
            request_id=envelope.request_id,
            decision=Decision.REQUIRE_APPROVAL,
            reason=f"Outbound email to '{recipient}' requires human approval before sending.",
            decided_at=utc_now(),
        )
        self._approvals[approval_id] = pending
        self._pending_envelopes[approval_id] = envelope
        return GatewayResponse(
            request_id=envelope.request_id,
            decision=Decision.REQUIRE_APPROVAL,
            reason=pending.reason,
            policy_id="stub-require-approval-email",
            approval_id=approval_id,
            decided_at=utc_now(),
        )

    def _execute_synthetic_approved_action(self, envelope: ActionEnvelope) -> dict[str, Any]:
        if envelope.tool == ToolName.EMAIL_SEND:
            entry = {
                "message_id": f"synth-mail-{uuid4().hex[:8]}",
                "to": envelope.arguments.get("to", envelope.resource),
                "subject": envelope.arguments.get("subject", ""),
                "body": envelope.arguments.get("body", ""),
                "sent_at": utc_now().isoformat(),
            }
            self._workspace.setdefault("mailbox", {}).setdefault("sent", []).append(entry)
            return {"status": "synthetic_sent", **entry}
        return {"status": "ok"}
