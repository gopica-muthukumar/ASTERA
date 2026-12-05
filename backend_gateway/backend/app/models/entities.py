"""SQLAlchemy ORM models for the unified Live Security Guard database."""

from sqlalchemy import Boolean, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database import Base, UTCDateTime, utc_now


class PrincipalAccount(Base):
    """Synthetic demonstration user/agent account (stores salted password hash only)."""

    __tablename__ = "principal_accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    principal: Mapped[str] = mapped_column(String(100), unique=True, nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False)  # ADMIN, USER, AGENT, REVIEWER
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, default="tenant_alpha")
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[UTCDateTime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)

    sessions: Mapped[list["AuthSession"]] = relationship(back_populates="account", cascade="all, delete-orphan")


class AuthSession(Base):
    """Server-side authenticated session (stores SHA-256 token hash only)."""

    __tablename__ = "auth_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    principal: Mapped[str] = mapped_column(
        String(100), ForeignKey("principal_accounts.principal", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[UTCDateTime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)
    expires_at: Mapped[UTCDateTime] = mapped_column(UTCDateTime(), nullable=False)

    account: Mapped["PrincipalAccount"] = relationship(back_populates="sessions")


class TaskRecord(Base):
    """Workflow task establishing authorized scope for AI agent actions."""

    __tablename__ = "tasks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    owner_principal: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, default="tenant_alpha")
    session_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    allowed_tools_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    allowed_resources_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ACTIVE")
    created_at: Mapped[UTCDateTime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)


class PolicyRuleRecord(Base):
    """Stored demonstration and admin-managed policy rule metadata."""

    __tablename__ = "policy_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(150), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    tool: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    operation: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_pattern: Mapped[str] = mapped_column(String(255), nullable=False)
    effect: Mapped[str] = mapped_column(String(32), nullable=False)  # ALLOW, DENY, REQUIRE_APPROVAL
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_system_baseline: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_by: Mapped[str] = mapped_column(String(100), nullable=False, default="system")
    created_at: Mapped[UTCDateTime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)
    updated_at: Mapped[UTCDateTime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)


class ApprovalRequestRecord(Base):
    """One-time, action-bound human approval record for REQUIRE_APPROVAL decisions."""

    __tablename__ = "approval_requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    approval_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    task_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(String(64), nullable=False, default="sess_default", index=True)
    incident_id: Mapped[str] = mapped_column(String(64), nullable=False, default="inc_default", index=True)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, default="tenant_alpha", index=True)
    principal: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(100), nullable=False)
    tool: Mapped[str] = mapped_column(String(64), nullable=False)
    operation: Mapped[str] = mapped_column(String(64), nullable=False)
    resource: Mapped[str] = mapped_column(String(500), nullable=False)
    recipients_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    attachments_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    query_scope: Mapped[str | None] = mapped_column(Text, nullable=True)
    action_details_json: Mapped[str] = mapped_column(Text, nullable=False)
    action_digest: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    consequence: Mapped[str] = mapped_column(Text, nullable=False, default="External or privileged action requires reviewer confirmation.")
    approver_context: Mapped[str] = mapped_column(String(120), nullable=False, default="SecOps Reviewer")
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING", index=True)
    decided_by: Mapped[str | None] = mapped_column(String(100), nullable=True)
    decision_comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[UTCDateTime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)
    expires_at: Mapped[UTCDateTime] = mapped_column(UTCDateTime(), nullable=False)
    decided_at: Mapped[UTCDateTime | None] = mapped_column(UTCDateTime(), nullable=True)
    used_at: Mapped[UTCDateTime | None] = mapped_column(UTCDateTime(), nullable=True)


class SecurityEventRecord(Base):
    """Unified structured security & audit event record shared across Members 1, 2, 3 & 4."""

    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    decision: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    task_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    session_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    incident_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, default="tenant_alpha", index=True)
    correlation_stage: Mapped[str] = mapped_column(String(32), nullable=False, default="POLICY_DECISION", index=True)
    approval_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    principal: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(100), nullable=False)
    connector_id: Mapped[str] = mapped_column(String(128), nullable=False, default="gateway-broker")
    tool: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    operation: Mapped[str] = mapped_column(String(64), nullable=False)
    resource: Mapped[str] = mapped_column(String(500), nullable=False)
    arguments_redacted_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    data_labels_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    source_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    provenance_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False, default="v1.0.0-unified")
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    safe_next_step: Mapped[str] = mapped_column(Text, nullable=False, default="Inspect policy details in dashboard.")
    approval_metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    result_status: Mapped[str] = mapped_column(String(64), nullable=False, default="RECORDED")
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    incident_status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN")
    atee_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    dtde_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    redaction_applied: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    dimensions_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[UTCDateTime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now, index=True)


class AgentTaskStateRecord(Base):
    """Member 2 AgentOrchestrator task pause/resume persistence stored in the shared DB."""

    __tablename__ = "agent_tasks"

    task_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    principal: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String(64), nullable=False, default="tenant_alpha", index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    pending_approval_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pending_request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[UTCDateTime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)
    updated_at: Mapped[UTCDateTime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)

