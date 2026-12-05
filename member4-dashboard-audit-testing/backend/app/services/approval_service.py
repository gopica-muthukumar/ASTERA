"""Backend approval workflow service with expiry, anti-replay, and payload hash integrity."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status

from app.db.repository import SQLAlchemyAuditRepository
from app.interfaces.modules import AgentToolGatewayProtocol
from app.models.contracts import (
    ActionEnvelope,
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    ApprovalRequestCreate,
    ApprovalRequestRecord,
    ApprovalStatus,
    AuditEventCreate,
    DecisionType,
    IncidentStatus,
    SeverityLevel,
)
from app.security.redaction import compute_canonical_payload_hash, redact_value
from app.services.audit_service import AuditService


class ApprovalService:
    """Enforces backend-authoritative approval checks (never UI-only simulation)."""

    def __init__(
        self,
        repo: SQLAlchemyAuditRepository,
        audit_service: AuditService,
        agent_gateway: AgentToolGatewayProtocol,
        policy_version: str,
    ):
        self.repo = repo
        self.audit_service = audit_service
        self.agent_gateway = agent_gateway
        self.policy_version = policy_version

    def create_approval(self, payload: ApprovalRequestCreate) -> ApprovalRequestRecord:
        redacted_args, _ = redact_value(payload.arguments)
        args_dict = redacted_args if isinstance(redacted_args, dict) else {}
        payload_hash = compute_canonical_payload_hash(
            request_id=payload.request_id,
            tool=payload.tool,
            operation=payload.operation,
            resource=payload.resource,
            arguments_redacted=args_dict,
        )
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=payload.ttl_seconds)

        record = ApprovalRequestRecord(
            approval_id=f"apr-{uuid.uuid4().hex[:10]}",
            request_id=payload.request_id,
            task_id=payload.task_id,
            session_id=payload.session_id,
            incident_id=payload.incident_id,
            principal=payload.principal,
            agent_id=payload.agent_id,
            tool=payload.tool,
            operation=payload.operation,
            resource=payload.resource,
            recipients=payload.recipients,
            attachments=payload.attachments,
            query_scope=payload.query_scope,
            arguments_redacted=args_dict,
            payload_sha256=payload_hash,
            consequence=payload.consequence,
            policy_reason=payload.policy_reason,
            approver_context=payload.approver_context,
            status=ApprovalStatus.PENDING,
            created_at_utc=now,
            expires_at_utc=expires,
        )
        return self.repo.insert_approval(record)

    def list_approvals(self, status_filter: str | None = None) -> list[ApprovalRequestRecord]:
        return self.repo.list_approvals(status=status_filter)

    def decide_approval(
        self,
        approval_id: str,
        payload: ApprovalDecisionRequest,
        *,
        now_utc: datetime | None = None,
    ) -> ApprovalDecisionResponse:
        now = now_utc or datetime.now(timezone.utc)
        existing = self.repo.get_approval(approval_id)
        if not existing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Approval '{approval_id}' not found.",
            )

        # 1. Anti-replay: an approval can only be consumed once while PENDING.
        if existing.status != ApprovalStatus.PENDING:
            self.audit_service.record_event(
                AuditEventCreate(
                    request_id=existing.request_id,
                    task_id=existing.task_id,
                    session_id=existing.session_id,
                    incident_id=existing.incident_id,
                    correlation_stage="APPROVAL_DECISION",
                    principal=payload.approver_principal,
                    agent_id=existing.agent_id,
                    tool=existing.tool,
                    operation=existing.operation,
                    resource=existing.resource,
                    arguments=existing.arguments_redacted,
                    policy_version=self.policy_version,
                    decision=DecisionType.DENY,
                    reason=f"Approval replay rejected: approval '{approval_id}' is already in state {existing.status.value}.",
                    safe_next_step="Initiate a fresh tool request if the action is still legitimately required.",
                    approval_id=approval_id,
                    approval_metadata={"attempt": "replay", "prior_status": existing.status.value},
                    result_status="REPLAY_REJECTED",
                    severity=SeverityLevel.HIGH,
                    incident_status=IncidentStatus.CONTAINED,
                )
            )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Approval replay rejected: status is already {existing.status.value}.",
            )

        # 2. Expiry enforcement
        if now > existing.expires_at_utc:
            self.repo.update_approval_status(
                approval_id,
                status=ApprovalStatus.EXPIRED,
                decided_at_utc=now,
                decided_by=payload.approver_principal,
                decision_comment="Expired before operator confirmation.",
            )
            self.audit_service.record_event(
                AuditEventCreate(
                    request_id=existing.request_id,
                    task_id=existing.task_id,
                    session_id=existing.session_id,
                    incident_id=existing.incident_id,
                    correlation_stage="APPROVAL_DECISION",
                    principal=payload.approver_principal,
                    agent_id=existing.agent_id,
                    tool=existing.tool,
                    operation=existing.operation,
                    resource=existing.resource,
                    arguments=existing.arguments_redacted,
                    policy_version=self.policy_version,
                    decision=DecisionType.DENY,
                    reason=f"Approval '{approval_id}' expired at {existing.expires_at_utc.isoformat()} UTC.",
                    safe_next_step="Re-submit action through the gateway to issue a new time-bounded approval.",
                    approval_id=approval_id,
                    approval_metadata={"expired_at_utc": existing.expires_at_utc.isoformat()},
                    result_status="EXPIRED_REJECTED",
                    severity=SeverityLevel.MEDIUM,
                    incident_status=IncidentStatus.CONTAINED,
                )
            )
            raise HTTPException(
                status_code=status.HTTP_410_GONE,
                detail="Approval has expired and cannot be executed.",
            )

        # 3. Payload integrity check (prevents confused-deputy / altered arguments)
        if payload.expected_payload_sha256 != existing.payload_sha256:
            self.repo.update_approval_status(
                approval_id,
                status=ApprovalStatus.REPLAY_REJECTED,
                decided_at_utc=now,
                decided_by=payload.approver_principal,
                decision_comment="Payload digest mismatch detected.",
            )
            self.audit_service.record_event(
                AuditEventCreate(
                    request_id=existing.request_id,
                    task_id=existing.task_id,
                    session_id=existing.session_id,
                    incident_id=existing.incident_id,
                    correlation_stage="APPROVAL_DECISION",
                    principal=payload.approver_principal,
                    agent_id=existing.agent_id,
                    tool=existing.tool,
                    operation=existing.operation,
                    resource=existing.resource,
                    arguments=existing.arguments_redacted,
                    policy_version=self.policy_version,
                    decision=DecisionType.DENY,
                    reason="Confused-deputy protection: approval payload SHA-256 mismatch; action parameters were altered.",
                    safe_next_step="Inspect session integrity and block altered tool arguments.",
                    approval_id=approval_id,
                    approval_metadata={"integrity_check": "FAILED_HASH_MISMATCH"},
                    result_status="TAMPER_REJECTED",
                    severity=SeverityLevel.CRITICAL,
                    incident_status=IncidentStatus.CONTAINED,
                )
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Approval payload integrity mismatch; altered parameters rejected.",
            )

        # 4. Commit valid operator decision
        if payload.decision == "APPROVE":
            updated = self.repo.update_approval_status(
                approval_id,
                status=ApprovalStatus.APPROVED,
                decided_at_utc=now,
                decided_by=payload.approver_principal,
                decision_comment=payload.comment,
            )
            if updated is None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Approval replay rejected: approval was already decided concurrently.",
                )
            envelope = ActionEnvelope(
                request_id=existing.request_id,
                task_id=existing.task_id,
                session_id=existing.session_id,
                incident_id=existing.incident_id,
                principal=existing.principal,
                agent_id=existing.agent_id,
                tool=existing.tool,
                operation=existing.operation,
                resource=existing.resource,
                arguments=existing.arguments_redacted,
            )
            exec_status = self.agent_gateway.execute_simulated_tool(envelope, approved=True)
            audit_record = self.audit_service.record_event(
                AuditEventCreate(
                    request_id=existing.request_id,
                    task_id=existing.task_id,
                    session_id=existing.session_id,
                    incident_id=existing.incident_id,
                    correlation_stage="EXECUTION_RESULT",
                    principal=payload.approver_principal,
                    agent_id=existing.agent_id,
                    tool=existing.tool,
                    operation=existing.operation,
                    resource=existing.resource,
                    arguments=existing.arguments_redacted,
                    policy_version=self.policy_version,
                    decision=DecisionType.ALLOW,
                    reason=f"Operator '{payload.approver_principal}' approved action within TTL and hash binding.",
                    safe_next_step="Action completed in simulated environment; continue monitoring.",
                    approval_id=approval_id,
                    approval_metadata={
                        "decision": "APPROVED",
                        "approver": payload.approver_principal,
                        "payload_sha256": existing.payload_sha256,
                        "comment": payload.comment,
                    },
                    result_status=exec_status,
                    latency_ms=4.2,
                    severity=SeverityLevel.LOW,
                    incident_status=IncidentStatus.RESOLVED,
                )
            )
            return ApprovalDecisionResponse(
                approval=updated,
                audit_event=audit_record,
                execution_status=exec_status,
                message="Approval verified and simulated tool action executed.",
            )

        updated = self.repo.update_approval_status(
            approval_id,
            status=ApprovalStatus.REJECTED,
            decided_at_utc=now,
            decided_by=payload.approver_principal,
            decision_comment=payload.comment,
        )
        if updated is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Approval replay rejected: approval was already decided concurrently.",
            )
        audit_record = self.audit_service.record_event(
            AuditEventCreate(
                request_id=existing.request_id,
                task_id=existing.task_id,
                session_id=existing.session_id,
                incident_id=existing.incident_id,
                correlation_stage="APPROVAL_DECISION",
                principal=payload.approver_principal,
                agent_id=existing.agent_id,
                tool=existing.tool,
                operation=existing.operation,
                resource=existing.resource,
                arguments=existing.arguments_redacted,
                policy_version=self.policy_version,
                decision=DecisionType.DENY,
                reason=f"Operator '{payload.approver_principal}' rejected pending approval.",
                safe_next_step="Action cancelled safely; notify task owner if legitimate.",
                approval_id=approval_id,
                approval_metadata={
                    "decision": "REJECTED",
                    "approver": payload.approver_principal,
                    "comment": payload.comment,
                },
                result_status="REJECTED_BY_OPERATOR",
                latency_ms=2.1,
                severity=SeverityLevel.MEDIUM,
                incident_status=IncidentStatus.CONTAINED,
            )
        )
        return ApprovalDecisionResponse(
            approval=updated,
            audit_event=audit_record,
            execution_status="REJECTED_BY_OPERATOR",
            message="Approval rejected; action was never executed.",
        )
