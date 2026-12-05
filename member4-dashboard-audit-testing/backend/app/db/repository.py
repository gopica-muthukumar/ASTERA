"""SQLAlchemy ORM models and repository for audit events and approvals.

Structured with standard SQLAlchemy types (JSON, DateTime(timezone=True), String,
Boolean, Float, Integer, Text) so switching from SQLite to PostgreSQL requires
only updating LSG_DATABASE_URL.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from sqlalchemy import Boolean, DateTime, Float, Integer, JSON, String, Text, desc, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from app.db.base import Base
from app.models.contracts import (
    ApprovalRequestRecord,
    ApprovalStatus,
    ATEEState,
    AuditEventRecord,
    DecisionType,
    DTDEState,
    IncidentStatus,
    ProvenanceInfo,
    SeverityLevel,
)


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class AuditEventORM(Base):
    __tablename__ = "audit_events"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    timestamp_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True)
    task_id: Mapped[str] = mapped_column(String(64), index=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    incident_id: Mapped[str] = mapped_column(String(64), index=True)
    correlation_stage: Mapped[str] = mapped_column(String(32), index=True)
    principal: Mapped[str] = mapped_column(String(128), index=True)
    agent_id: Mapped[str] = mapped_column(String(128), index=True)
    connector_id: Mapped[str] = mapped_column(String(128))
    tool: Mapped[str] = mapped_column(String(64), index=True)
    operation: Mapped[str] = mapped_column(String(64))
    resource: Mapped[str] = mapped_column(String(512))
    arguments_redacted: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    data_labels: Mapped[list[str]] = mapped_column(JSON, default=list)
    source_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    provenance_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    policy_version: Mapped[str] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(32), index=True)
    reason: Mapped[str] = mapped_column(Text)
    safe_next_step: Mapped[str] = mapped_column(Text)
    approval_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    approval_metadata: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    result_status: Mapped[str] = mapped_column(String(64))
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    incident_status: Mapped[str] = mapped_column(String(32), index=True)
    atee_strikes: Mapped[int] = mapped_column(Integer, default=0)
    atee_escalated: Mapped[bool] = mapped_column(Boolean, default=False)
    atee_suspended: Mapped[bool] = mapped_column(Boolean, default=False)
    atee_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    atee_recovery_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dtde_decoy_delivered: Mapped[bool] = mapped_column(Boolean, default=False)
    dtde_decoy_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dtde_decoy_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    redaction_applied: Mapped[bool] = mapped_column(Boolean, default=True)


class ApprovalORM(Base):
    __tablename__ = "approvals"

    approval_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True)
    task_id: Mapped[str] = mapped_column(String(64), index=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    incident_id: Mapped[str] = mapped_column(String(64), index=True)
    principal: Mapped[str] = mapped_column(String(128))
    agent_id: Mapped[str] = mapped_column(String(128))
    tool: Mapped[str] = mapped_column(String(64))
    operation: Mapped[str] = mapped_column(String(64))
    resource: Mapped[str] = mapped_column(String(512))
    recipients: Mapped[list[str]] = mapped_column(JSON, default=list)
    attachments: Mapped[list[str]] = mapped_column(JSON, default=list)
    query_scope: Mapped[str | None] = mapped_column(Text, nullable=True)
    arguments_redacted: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    payload_sha256: Mapped[str] = mapped_column(String(64))
    consequence: Mapped[str] = mapped_column(Text)
    policy_reason: Mapped[str] = mapped_column(Text)
    approver_context: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(32), index=True)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    decided_at_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decision_comment: Mapped[str | None] = mapped_column(Text, nullable=True)


class SQLAlchemyAuditRepository:
    """Persistence adapter for audit events and approval records."""

    def __init__(self, db: Session):
        self.db = db

    @staticmethod
    def to_audit_record(row: AuditEventORM) -> AuditEventRecord:
        provenance = ProvenanceInfo(**row.provenance_json) if row.provenance_json else None
        return AuditEventRecord(
            event_id=row.event_id,
            timestamp_utc=_utc(row.timestamp_utc) or datetime.now(timezone.utc),
            request_id=row.request_id,
            task_id=row.task_id,
            session_id=row.session_id,
            incident_id=row.incident_id,
            correlation_stage=row.correlation_stage,  # type: ignore[arg-type]
            principal=row.principal,
            agent_id=row.agent_id,
            connector_id=row.connector_id,
            tool=row.tool,
            operation=row.operation,
            resource=row.resource,
            arguments_redacted=row.arguments_redacted or {},
            data_labels=row.data_labels or [],
            source_ids=row.source_ids or [],
            provenance=provenance,
            policy_version=row.policy_version,
            decision=DecisionType(row.decision),
            reason=row.reason,
            safe_next_step=row.safe_next_step,
            approval_id=row.approval_id,
            approval_metadata=row.approval_metadata,
            result_status=row.result_status,
            latency_ms=row.latency_ms,
            severity=SeverityLevel(row.severity),
            incident_status=IncidentStatus(row.incident_status),
            atee=ATEEState(
                strikes=row.atee_strikes,
                escalated=row.atee_escalated,
                suspended=row.atee_suspended,
                reason=row.atee_reason,
                recovery_status=row.atee_recovery_status,
            ),
            dtde=DTDEState(
                decoy_delivered=row.dtde_decoy_delivered,
                decoy_type=row.dtde_decoy_type,
                decoy_id=row.dtde_decoy_id,
            ),
            redaction_applied=row.redaction_applied,
        )

    @staticmethod
    def to_approval_record(row: ApprovalORM) -> ApprovalRequestRecord:
        return ApprovalRequestRecord(
            approval_id=row.approval_id,
            request_id=row.request_id,
            task_id=row.task_id,
            session_id=row.session_id,
            incident_id=row.incident_id,
            principal=row.principal,
            agent_id=row.agent_id,
            tool=row.tool,
            operation=row.operation,
            resource=row.resource,
            recipients=row.recipients or [],
            attachments=row.attachments or [],
            query_scope=row.query_scope,
            arguments_redacted=row.arguments_redacted or {},
            payload_sha256=row.payload_sha256,
            consequence=row.consequence,
            policy_reason=row.policy_reason,
            approver_context=row.approver_context,
            status=ApprovalStatus(row.status),
            created_at_utc=_utc(row.created_at_utc) or datetime.now(timezone.utc),
            expires_at_utc=_utc(row.expires_at_utc) or datetime.now(timezone.utc),
            decided_at_utc=_utc(row.decided_at_utc),
            decided_by=row.decided_by,
            decision_comment=row.decision_comment,
        )

    def insert_audit_event(self, record: AuditEventRecord) -> AuditEventRecord:
        row = AuditEventORM(
            event_id=record.event_id,
            timestamp_utc=_utc(record.timestamp_utc),
            request_id=record.request_id,
            task_id=record.task_id,
            session_id=record.session_id,
            incident_id=record.incident_id,
            correlation_stage=record.correlation_stage,
            principal=record.principal,
            agent_id=record.agent_id,
            connector_id=record.connector_id,
            tool=record.tool,
            operation=record.operation,
            resource=record.resource,
            arguments_redacted=record.arguments_redacted,
            data_labels=record.data_labels,
            source_ids=record.source_ids,
            provenance_json=record.provenance.model_dump() if record.provenance else None,
            policy_version=record.policy_version,
            decision=record.decision.value,
            reason=record.reason,
            safe_next_step=record.safe_next_step,
            approval_id=record.approval_id,
            approval_metadata=record.approval_metadata,
            result_status=record.result_status,
            latency_ms=record.latency_ms,
            severity=record.severity.value,
            incident_status=record.incident_status.value,
            atee_strikes=record.atee.strikes,
            atee_escalated=record.atee.escalated,
            atee_suspended=record.atee.suspended,
            atee_reason=record.atee.reason,
            atee_recovery_status=record.atee.recovery_status,
            dtde_decoy_delivered=record.dtde.decoy_delivered,
            dtde_decoy_type=record.dtde.decoy_type,
            dtde_decoy_id=record.dtde.decoy_id,
            redaction_applied=record.redaction_applied,
        )
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return self.to_audit_record(row)

    def list_audit_events(
        self,
        *,
        decision: str | None = None,
        severity: str | None = None,
        tool: str | None = None,
        session_id: str | None = None,
        task_id: str | None = None,
        incident_id: str | None = None,
        search: str | None = None,
        limit: int = 200,
    ) -> list[AuditEventRecord]:
        stmt = select(AuditEventORM).order_by(desc(AuditEventORM.timestamp_utc))
        if decision:
            stmt = stmt.where(AuditEventORM.decision == decision)
        if severity:
            stmt = stmt.where(AuditEventORM.severity == severity)
        if tool:
            stmt = stmt.where(AuditEventORM.tool == tool)
        if session_id:
            stmt = stmt.where(AuditEventORM.session_id == session_id)
        if task_id:
            stmt = stmt.where(AuditEventORM.task_id == task_id)
        if incident_id:
            stmt = stmt.where(AuditEventORM.incident_id == incident_id)

        rows = list(self.db.scalars(stmt.limit(limit)).all())
        records = [self.to_audit_record(r) for r in rows]

        if search:
            q = search.strip().lower()
            records = [
                rec
                for rec in records
                if q in rec.request_id.lower()
                or q in rec.task_id.lower()
                or q in rec.session_id.lower()
                or q in rec.incident_id.lower()
                or q in rec.tool.lower()
                or q in rec.operation.lower()
                or q in rec.resource.lower()
                or q in rec.reason.lower()
                or q in rec.principal.lower()
            ]
        return records

    def get_audit_event(self, event_id: str) -> AuditEventRecord | None:
        row = self.db.get(AuditEventORM, event_id)
        return self.to_audit_record(row) if row else None

    def get_correlated_timeline(
        self,
        *,
        task_id: str | None = None,
        session_id: str | None = None,
        incident_id: str | None = None,
        request_id: str | None = None,
    ) -> list[AuditEventRecord]:
        stmt = select(AuditEventORM).order_by(AuditEventORM.timestamp_utc.asc())
        if task_id:
            stmt = stmt.where(AuditEventORM.task_id == task_id)
        if session_id:
            stmt = stmt.where(AuditEventORM.session_id == session_id)
        if incident_id:
            stmt = stmt.where(AuditEventORM.incident_id == incident_id)
        if request_id:
            stmt = stmt.where(AuditEventORM.request_id == request_id)
        rows = list(self.db.scalars(stmt).all())
        return [self.to_audit_record(r) for r in rows]

    def insert_approval(self, record: ApprovalRequestRecord) -> ApprovalRequestRecord:
        row = ApprovalORM(
            approval_id=record.approval_id,
            request_id=record.request_id,
            task_id=record.task_id,
            session_id=record.session_id,
            incident_id=record.incident_id,
            principal=record.principal,
            agent_id=record.agent_id,
            tool=record.tool,
            operation=record.operation,
            resource=record.resource,
            recipients=record.recipients,
            attachments=record.attachments,
            query_scope=record.query_scope,
            arguments_redacted=record.arguments_redacted,
            payload_sha256=record.payload_sha256,
            consequence=record.consequence,
            policy_reason=record.policy_reason,
            approver_context=record.approver_context,
            status=record.status.value,
            created_at_utc=_utc(record.created_at_utc),
            expires_at_utc=_utc(record.expires_at_utc),
            decided_at_utc=_utc(record.decided_at_utc),
            decided_by=record.decided_by,
            decision_comment=record.decision_comment,
        )
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return self.to_approval_record(row)

    def get_approval(self, approval_id: str) -> ApprovalRequestRecord | None:
        row = self.db.get(ApprovalORM, approval_id)
        return self.to_approval_record(row) if row else None

    def list_approvals(self, status: str | None = None) -> list[ApprovalRequestRecord]:
        stmt = select(ApprovalORM).order_by(desc(ApprovalORM.created_at_utc))
        if status:
            stmt = stmt.where(ApprovalORM.status == status)
        rows = list(self.db.scalars(stmt).all())
        return [self.to_approval_record(r) for r in rows]

    def update_approval_status(
        self,
        approval_id: str,
        *,
        status: ApprovalStatus,
        decided_at_utc: datetime,
        decided_by: str,
        decision_comment: str | None = None,
    ) -> ApprovalRequestRecord | None:
        from sqlalchemy import update

        stmt = (
            update(ApprovalORM)
            .where(ApprovalORM.approval_id == approval_id, ApprovalORM.status == ApprovalStatus.PENDING.value)
            .values(
                status=status.value,
                decided_at_utc=_utc(decided_at_utc),
                decided_by=decided_by,
                decision_comment=decision_comment,
            )
        )
        result = self.db.execute(stmt)
        self.db.commit()
        if result.rowcount != 1:
            return None
        row = self.db.get(ApprovalORM, approval_id)
        return self.to_approval_record(row) if row else None
