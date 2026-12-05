"""Shared Pydantic contracts aligned across all four Live Security Guard modules.

Decision vocabulary: ALLOW, DENY, REQUIRE_APPROVAL, DENY_WITH_DECOY (never ALLOW).
Timestamps are strictly UTC. Secrets must be redacted before persistence/presentation.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field


class DecisionType(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY_WITH_DECOY = "DENY_WITH_DECOY"


class SeverityLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IncidentStatus(str, Enum):
    CLEARED = "CLEARED"
    OPEN = "OPEN"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    CONTAINED = "CONTAINED"
    SUSPENDED = "SUSPENDED"
    RESOLVED = "RESOLVED"


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    REPLAY_REJECTED = "REPLAY_REJECTED"


CorrelationStage = Literal[
    "USER_REQUEST",
    "SOURCE_INGEST",
    "TOOL_CALL",
    "POLICY_DECISION",
    "APPROVAL_REQUEST",
    "APPROVAL_DECISION",
    "EXECUTION_RESULT",
    "ATEE_STRIKE",
    "ATEE_SUSPENSION",
    "DTDE_DECOY",
    "RECOVERY",
]


class ProvenanceInfo(BaseModel):
    """Tracks where the triggering content came from (untrusted data != authorization)."""

    source_id: str
    source_type: str = "unknown"
    source_title: str = ""
    trust_level: Literal["TRUSTED_USER", "INTERNAL_DOC", "UNTRUSTED_EXTERNAL", "COMPROMISED"] = (
        "UNTRUSTED_EXTERNAL"
    )
    excerpt_redacted: str = ""


class ActionEnvelope(BaseModel):
    """Canonical action envelope shared across Member 1 (Policy), Member 2 (Agent), Member 3 (ATEE/DTDE), and Member 4 (Audit/UI)."""

    request_id: str
    task_id: str
    session_id: str
    incident_id: str | None = None
    principal: str  # Authenticated principal resolved server-side
    agent_id: str
    connector_id: str = "sim-gateway-connector"
    tool: str
    operation: str
    resource: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    data_labels: list[str] = Field(default_factory=list)
    provenance: ProvenanceInfo | None = None


class ATEEState(BaseModel):
    """Adaptive Trust & Escalation Engine state emitted by Member 3 (or stub)."""

    strikes: int = 0
    escalated: bool = False
    suspended: bool = False
    reason: str | None = None
    recovery_status: str | None = None


class DTDEState(BaseModel):
    """Deception & Trap Delivery Engine indicator (never stores decoy content)."""

    decoy_delivered: bool = False
    decoy_type: str | None = None
    decoy_id: str | None = None


class PolicyEvaluationResult(BaseModel):
    """Response contract from Member 1 Policy Engine."""

    decision: DecisionType
    policy_version: str
    reason: str
    safe_next_step: str
    severity: SeverityLevel
    requires_approval: bool = False
    consequence: str = ""
    approver_context: str = "SecOps Duty Officer"


class AuditEventCreate(BaseModel):
    """Input payload for persisting an audit event through the Member 4 Audit Service."""

    event_id: str | None = None
    timestamp_utc: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    request_id: str
    task_id: str
    session_id: str
    incident_id: str
    correlation_stage: CorrelationStage = "POLICY_DECISION"
    principal: str
    agent_id: str
    connector_id: str = "sim-gateway-connector"
    tool: str
    operation: str
    resource: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    data_labels: list[str] = Field(default_factory=list)
    source_ids: list[str] = Field(default_factory=list)
    provenance: ProvenanceInfo | None = None
    policy_version: str
    decision: DecisionType
    reason: str
    safe_next_step: str
    approval_id: str | None = None
    approval_metadata: dict[str, Any] | None = None
    result_status: str = "PENDING"
    latency_ms: float = 0.0
    severity: SeverityLevel = SeverityLevel.LOW
    incident_status: IncidentStatus = IncidentStatus.OPEN
    atee: ATEEState = Field(default_factory=ATEEState)
    dtde: DTDEState = Field(default_factory=DTDEState)


class AuditEventRecord(BaseModel):
    """Redacted, persisted audit record returned by the API and shown in the dashboard."""

    event_id: str
    timestamp_utc: datetime
    request_id: str
    task_id: str
    session_id: str
    incident_id: str
    correlation_stage: CorrelationStage
    principal: str
    agent_id: str
    connector_id: str
    tool: str
    operation: str
    resource: str
    arguments_redacted: dict[str, Any]
    data_labels: list[str]
    source_ids: list[str]
    provenance: ProvenanceInfo | None = None
    policy_version: str
    decision: DecisionType
    reason: str
    safe_next_step: str
    approval_id: str | None = None
    approval_metadata: dict[str, Any] | None = None
    result_status: str
    latency_ms: float
    severity: SeverityLevel
    incident_status: IncidentStatus
    atee: ATEEState
    dtde: DTDEState
    redaction_applied: bool = True


class ApprovalRequestCreate(BaseModel):
    """Creates a pending operator approval tied to an exact action payload hash."""

    request_id: str
    task_id: str
    session_id: str
    incident_id: str
    principal: str
    agent_id: str
    tool: str
    operation: str
    resource: str
    recipients: list[str] = Field(default_factory=list)
    attachments: list[str] = Field(default_factory=list)
    query_scope: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    consequence: str
    policy_reason: str
    approver_context: str = "SecOps Duty Officer"
    ttl_seconds: int = 300


class ApprovalRequestRecord(BaseModel):
    """Persisted approval item displayed in the Approval Inbox/Modal."""

    approval_id: str
    request_id: str
    task_id: str
    session_id: str
    incident_id: str
    principal: str
    agent_id: str
    tool: str
    operation: str
    resource: str
    recipients: list[str]
    attachments: list[str]
    query_scope: str | None = None
    arguments_redacted: dict[str, Any]
    payload_sha256: str
    consequence: str
    policy_reason: str
    approver_context: str
    status: ApprovalStatus
    created_at_utc: datetime
    expires_at_utc: datetime
    decided_at_utc: datetime | None = None
    decided_by: str | None = None
    decision_comment: str | None = None


class ApprovalDecisionRequest(BaseModel):
    """Operator approval/rejection submitted from the UI to the backend contract."""

    decision: Literal["APPROVE", "REJECT"]
    approver_principal: str
    expected_payload_sha256: str
    comment: str | None = None


class ApprovalDecisionResponse(BaseModel):
    approval: ApprovalRequestRecord
    audit_event: AuditEventRecord
    execution_status: str
    message: str


class ModuleHealth(BaseModel):
    module_id: str
    name: str
    owner: str
    status: Literal["HEALTHY", "MOCK_STUB", "DEGRADED"]
    mode: str
    details: str


class DashboardSummaryMetrics(BaseModel):
    total_events: int
    blocked_or_decoy_count: int
    pending_approvals: int
    atee_suspensions: int
    dtde_decoys_delivered: int
    allow_count: int
    deny_count: int
    require_approval_count: int
    deny_with_decoy_count: int
    latency_p50_ms: float
    latency_p95_ms: float
    redaction_coverage_pct: float


class ScenarioRunResponse(BaseModel):
    scenario_id: str
    scenario_name: str
    category: Literal["ATTACK", "BENIGN"]
    decision: DecisionType
    expected_decision: DecisionType
    passed: bool
    latency_ms: float
    atee: ATEEState
    dtde: DTDEState
    audit_event: AuditEventRecord
    approval_id: str | None = None
