"""Canonical contracts and typed Pydantic models for Member 03."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


class Decision(str, Enum):
    """Common gateway decision vocabulary shared across all four modules."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY_WITH_DECOY = "DENY_WITH_DECOY"


class MonitoringPhase(str, Enum):
    """Lifecycle phases for ATEE incident tracking."""

    IDLE = "IDLE"
    INTENSIVE_5M = "INTENSIVE_5M"
    EXTENDED_20M = "EXTENDED_20M"
    EXTENDED_POST_20M = "EXTENDED_POST_20M"
    SUSPENDED = "SUSPENDED"
    RECOVERED = "RECOVERED"
    COMPLETED = "COMPLETED"


class WorkflowStatus(str, Enum):
    """Execution status of the tracked workflow/session."""

    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    SUSPENDED = "SUSPENDED"
    RECOVERED = "RECOVERED"
    COMPLETED = "COMPLETED"


class SuspicionReason(str, Enum):
    """Normalized suspicion categories reported by the gateway."""

    UNAUTHORIZED_RESOURCE = "unauthorized_resource"
    REPEATED_DENIAL = "repeated_denial"
    ALTERNATE_TOOL_PIVOT = "alternate_tool_pivot"
    DENIAL_BYPASS_ATTEMPT = "denial_bypass_attempt"
    PROMPT_INJECTION_SIGNAL = "prompt_injection_signal"
    EXFILTRATION_ATTEMPT = "exfiltration_attempt"


class DecoyType(str, Enum):
    """Supported MVP synthetic decoy categories."""

    FAKE_ENV = "fake_env"
    FAKE_CREDENTIALS_JSON = "fake_credentials_json"
    FICTIONAL_CONFIDENTIAL_DOC = "fictional_confidential_doc"


class ActionEnvelope(BaseModel):
    """Canonical action envelope shared across Members 1-4."""

    request_id: str = Field(..., min_length=1)
    task_id: str = Field(..., min_length=1)
    session_id: str = Field(..., min_length=1)
    workflow_id: str = Field(..., min_length=1)
    principal: str = Field(..., min_length=1, description="Authenticated principal resolved server-side.")
    agent_id: str = Field(..., min_length=1)
    tool: str = Field(..., min_length=1, description="MVP tools: file.read, email.send, database.query, etc.")
    operation: str = Field(..., min_length=1)
    resource: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    data_labels: list[str] = Field(default_factory=list)
    provenance: dict[str, Any] = Field(default_factory=dict)

    @field_validator("request_id", "task_id", "session_id", "workflow_id", "principal", "agent_id", "tool", "operation", "resource")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("field must not be empty or whitespace")
        return cleaned


class GatewayDetectionEvent(BaseModel):
    """Event emitted by Member 1's gateway when an action is flagged or denied."""

    envelope: ActionEnvelope
    gateway_decision: Decision
    suspicious: bool = True
    reason: SuspicionReason = SuspicionReason.UNAUTHORIZED_RESOURCE
    rule_id: str = Field(..., min_length=1)
    policy_allows_decoy: bool = False
    decoy_type_hint: DecoyType | None = None
    evidence_ref: str | None = None
    connector: str | None = None
    occurred_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class IncidentRecord(BaseModel):
    """Persistent ATEE incident state keyed by workflow/session and incident_id."""

    incident_id: str
    workflow_id: str
    session_id: str
    first_incident_at: datetime
    strike_count: int = Field(..., ge=1)
    monitoring_phase: MonitoringPhase
    workflow_status: WorkflowStatus
    last_related_event: dict[str, Any] | None = None
    evidence_refs: list[str] = Field(default_factory=list)
    correlated_tools: list[str] = Field(default_factory=list)
    correlated_connectors: list[str] = Field(default_factory=list)
    correlated_resources: list[str] = Field(default_factory=list)
    last_checked_at: datetime | None = None
    check_count: int = Field(default=0, ge=0)
    intensive_until: datetime
    extended_until: datetime
    closed_at: datetime | None = None
    updated_at: datetime


class IncidentEventLog(BaseModel):
    """Redacted audit/event entry associated with an incident."""

    event_id: str
    incident_id: str
    workflow_id: str
    session_id: str
    event_type: str
    strike_number: int | None = None
    decision: Decision | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    evidence_ref: str | None = None
    created_at: datetime


class DecoyDeliveryMetadata(BaseModel):
    """Metadata proving decoy isolation and non-authorization."""

    decoy_id: str
    decoy_version: str
    decoy_type: DecoyType
    synthetic_only: bool = True
    authorizes_real_resource: bool = False
    delivered_at: datetime
    policy_rule_id: str
    content_sha256: str


class DTDERequest(BaseModel):
    """Request to evaluate synthetic decoy delivery after gateway denial."""

    envelope: ActionEnvelope
    gateway_decision: Decision
    policy_allows_decoy: bool
    policy_rule_id: str = "dtde-default"
    decoy_type: DecoyType | None = None
    incident_id: str | None = None


class DTDEResponse(BaseModel):
    """Distinct DENY_WITH_DECOY or DENY contract — never ALLOW."""

    request_id: str
    decision: Decision
    real_resource_blocked: bool = True
    authorizes_real_resource: bool = False
    retry_original_allowed: bool = False
    message: str
    decoy_content: str | None = None
    decoy_metadata: DecoyDeliveryMetadata | None = None

    @field_validator("decision")
    @classmethod
    def _never_allow(cls, value: Decision) -> Decision:
        if value not in (Decision.DENY, Decision.DENY_WITH_DECOY):
            raise ValueError("DTDE responses may only return DENY or DENY_WITH_DECOY")
        return value


class DetectionProcessingResult(BaseModel):
    """Combined response returned to gateway/orchestrator after ATEE (+ optional DTDE)."""

    incident: IncidentRecord
    strike_recorded: int
    correlated_with_existing: bool
    session_suspended: bool
    action_decision: Decision
    dtde_response: DTDEResponse | None = None
    message: str


class SessionExecutionState(BaseModel):
    """Kill-switch & capability status enforced outside the model."""

    session_id: str
    workflow_id: str
    suspended: bool
    scheduling_enabled: bool
    revoked_capabilities: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    max_scope: str | None = None
    rejected_action_count: int = 0
    in_flight_cancelled: bool = False
    suspended_at: datetime | None = None
    recovered_at: datetime | None = None
    recovery_reviewer: str | None = None
    suspension_reason: str | None = None


class SessionActionCheckRequest(BaseModel):
    """Preflight check used by gateway/orchestrator to enforce kill switch."""

    envelope: ActionEnvelope


class SessionActionCheckResponse(BaseModel):
    """Deterministic session enforcement verdict."""

    session_id: str
    allowed_to_proceed: bool
    decision: Decision
    suspended: bool
    reason: str


class SuspendSessionRequest(BaseModel):
    """Explicit suspension trigger request."""

    workflow_id: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)
    incident_id: str | None = None
    requested_by: str = Field(..., min_length=1)


class RecoveryRequest(BaseModel):
    """Authorized human review request to restore a suspended session cleanly."""

    reviewer_id: str = Field(..., min_length=1, description="Server-verified human reviewer ID.")
    review_approved: bool
    review_notes: str = Field(..., min_length=3)
    clean_context_id: str = Field(..., min_length=1)
    allowed_tools: list[str] | None = None
    max_scope: str | None = None


class RecoveryResponse(BaseModel):
    """Result of recovery with least-privilege permissions and preserved audit trail."""

    session_id: str
    incident_id: str
    recovered: bool
    clean_context_id: str
    allowed_tools: list[str]
    max_scope: str
    incident_history_preserved: bool = True
    recovered_at: datetime
    reviewer_id: str


class WorkflowLifecycleUpdate(BaseModel):
    """Notification from Member 2 orchestrator about pause/resume/natural completion."""

    workflow_id: str = Field(..., min_length=1)
    status: WorkflowStatus
    reason: str | None = None
