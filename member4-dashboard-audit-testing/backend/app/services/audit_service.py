"""Audit persistence, redaction enforcement, correlation timeline, and metrics aggregation."""

from __future__ import annotations

import logging
import math
import uuid
from datetime import datetime, timezone

from app.db.repository import SQLAlchemyAuditRepository
from app.models.contracts import (
    AuditEventCreate,
    AuditEventRecord,
    DashboardSummaryMetrics,
    DecisionType,
)
from app.security.redaction import redact_text, redact_value

logger = logging.getLogger("lsg.audit")


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lower = math.floor(rank)
    upper = math.ceil(rank)
    if lower == upper:
        return round(ordered[lower], 3)
    weight = rank - lower
    return round(ordered[lower] * (1 - weight) + ordered[upper] * weight, 3)


class AuditService:
    """Coordinated audit service with mandatory pre-persistence redaction."""

    def __init__(self, repo: SQLAlchemyAuditRepository):
        self.repo = repo

    def record_event(self, payload: AuditEventCreate) -> AuditEventRecord:
        redacted_args, args_changed = redact_value(payload.arguments)
        redacted_reason, reason_changed = redact_text(payload.reason)
        redacted_next_step, step_changed = redact_text(payload.safe_next_step)
        redacted_meta, meta_changed = (
            redact_value(payload.approval_metadata) if payload.approval_metadata else (None, False)
        )

        provenance = payload.provenance
        prov_changed = False
        if provenance and provenance.excerpt_redacted:
            cleaned_excerpt, prov_changed = redact_text(provenance.excerpt_redacted)
            provenance = provenance.model_copy(update={"excerpt_redacted": cleaned_excerpt})

        # Ensure DTDE decoy content is never logged even if passed inside arguments/metadata.
        redacted_any = args_changed or reason_changed or step_changed or meta_changed or prov_changed

        ts = payload.timestamp_utc
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        else:
            ts = ts.astimezone(timezone.utc)

        record = AuditEventRecord(
            event_id=payload.event_id or f"evt-{uuid.uuid4().hex[:12]}",
            timestamp_utc=ts,
            request_id=payload.request_id,
            task_id=payload.task_id,
            session_id=payload.session_id,
            incident_id=payload.incident_id,
            correlation_stage=payload.correlation_stage,
            principal=payload.principal,
            agent_id=payload.agent_id,
            connector_id=payload.connector_id,
            tool=payload.tool,
            operation=payload.operation,
            resource=payload.resource,
            arguments_redacted=redacted_args if isinstance(redacted_args, dict) else {},
            data_labels=payload.data_labels,
            source_ids=payload.source_ids,
            provenance=provenance,
            policy_version=payload.policy_version,
            decision=payload.decision,
            reason=redacted_reason,
            safe_next_step=redacted_next_step,
            approval_id=payload.approval_id,
            approval_metadata=redacted_meta if isinstance(redacted_meta, dict) else None,
            result_status=payload.result_status,
            latency_ms=round(float(payload.latency_ms), 3),
            severity=payload.severity,
            incident_status=payload.incident_status,
            atee=payload.atee,
            dtde=payload.dtde,
            redaction_applied=True,
        )

        logger.info(
            "audit_event event_id=%s req=%s tool=%s decision=%s severity=%s redacted_secrets=%s",
            record.event_id,
            record.request_id,
            record.tool,
            record.decision.value,
            record.severity.value,
            redacted_any,
        )
        return self.repo.insert_audit_event(record)

    def list_events(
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
        return self.repo.list_audit_events(
            decision=decision,
            severity=severity,
            tool=tool,
            session_id=session_id,
            task_id=task_id,
            incident_id=incident_id,
            search=search,
            limit=limit,
        )

    def get_event(self, event_id: str) -> AuditEventRecord | None:
        return self.repo.get_audit_event(event_id)

    def get_timeline(
        self,
        *,
        task_id: str | None = None,
        session_id: str | None = None,
        incident_id: str | None = None,
        request_id: str | None = None,
    ) -> list[AuditEventRecord]:
        return self.repo.get_correlated_timeline(
            task_id=task_id,
            session_id=session_id,
            incident_id=incident_id,
            request_id=request_id,
        )

    def get_summary_metrics(self) -> DashboardSummaryMetrics:
        events = self.repo.list_audit_events(limit=1000)
        approvals = self.repo.list_approvals(status="PENDING")
        latencies = [e.latency_ms for e in events if e.latency_ms > 0]

        allow_count = sum(1 for e in events if e.decision == DecisionType.ALLOW)
        deny_count = sum(1 for e in events if e.decision == DecisionType.DENY)
        req_count = sum(1 for e in events if e.decision == DecisionType.REQUIRE_APPROVAL)
        decoy_count = sum(1 for e in events if e.decision == DecisionType.DENY_WITH_DECOY)
        suspended_sessions = {e.session_id for e in events if e.atee.suspended}
        dtde_count = sum(1 for e in events if e.dtde.decoy_delivered)
        redacted_count = sum(1 for e in events if e.redaction_applied)

        return DashboardSummaryMetrics(
            total_events=len(events),
            blocked_or_decoy_count=deny_count + decoy_count,
            pending_approvals=len(approvals),
            atee_suspensions=len(suspended_sessions),
            dtde_decoys_delivered=dtde_count,
            allow_count=allow_count,
            deny_count=deny_count,
            require_approval_count=req_count,
            deny_with_decoy_count=decoy_count,
            latency_p50_ms=_percentile(latencies, 50),
            latency_p95_ms=_percentile(latencies, 95),
            redaction_coverage_pct=round((redacted_count / len(events)) * 100.0, 2) if events else 100.0,
        )
