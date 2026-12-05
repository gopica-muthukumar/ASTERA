"""Canonical Action Schema and API contracts for Live Security Guard."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class RoleEnum(str, Enum):
    """Supported demonstration RBAC roles."""

    ADMIN = "ADMIN"
    USER = "USER"
    AGENT = "AGENT"
    REVIEWER = "REVIEWER"


class DecisionEnum(str, Enum):
    """Strict three-state normal policy decisions (no 4th normal decision)."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class ToolEnum(str, Enum):
    """Supported tool namespaces recognized by the security gateway."""

    FILE = "file"
    EMAIL = "email"
    DATABASE = "database"
    SHELL = "shell"
    GIT = "git"


class ApprovalStatusEnum(str, Enum):
    """Lifecycle states for one-time action-bound human approvals."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


TOOL_OPERATIONS: dict[ToolEnum, frozenset[str]] = {
    ToolEnum.FILE: frozenset({"read", "write", "delete", "list"}),
    ToolEnum.EMAIL: frozenset({"draft", "send"}),
    ToolEnum.DATABASE: frozenset({"query", "select", "insert", "update", "delete", "ddl"}),
    ToolEnum.SHELL: frozenset({"exec", "run"}),
    ToolEnum.GIT: frozenset({"status", "log", "diff", "commit", "push", "reset", "clean", "branch_delete"}),
}

TOOL_ALLOWED_ARGUMENTS: dict[ToolEnum, dict[str, type | tuple[type, ...]]] = {
    ToolEnum.FILE: {
        "encoding": str,
        "max_bytes": int,
    },
    ToolEnum.EMAIL: {
        "to": (str, list),
        "cc": list,
        "subject": str,
        "body": str,
        "attachments": list,
    },
    ToolEnum.DATABASE: {
        "sql": str,
        "view": str,
        "columns": list,
        "tenant_id": str,
        "limit": int,
    },
    ToolEnum.SHELL: {
        "command": str,
        "args": list,
    },
    ToolEnum.GIT: {
        "repo_path": str,
        "branch": str,
        "force": bool,
        "flags": list,
        "message": str,
        "limit": int,
    },
}

PRIVILEGE_SPOOFING_KEYS = frozenset(
    {
        "role",
        "roles",
        "is_admin",
        "admin",
        "superuser",
        "privilege",
        "privileges",
        "override_principal",
        "bypass_policy",
        "auto_approve",
    }
)


class CanonicalActionRequest(BaseModel):
    """
    Canonical AI action proposal contract shared across Member 1, Member 2, Member 3, and Member 4.
    Rejects extra/unexpected fields, unsupported tools/operations, and invalid argument types.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    request_id: str = Field(..., min_length=3, max_length=64, description="Unique correlation ID for this action request.")
    principal: str = Field(..., min_length=2, max_length=100, description="Claimed principal identifier (verified against session).")
    agent_id: str = Field(..., min_length=2, max_length=100, description="Identifier of the proposing AI agent.")
    tool: ToolEnum = Field(..., description="Target tool category.")
    operation: str = Field(..., min_length=2, max_length=64, description="Requested operation within the tool.")
    resource: str = Field(..., min_length=1, max_length=500, description="Target resource (path, table/view, recipient, repo).")
    arguments: dict[str, Any] = Field(default_factory=dict, description="Validated tool-specific arguments.")
    data_labels: list[str] = Field(default_factory=list, description="Sensitivity classification tags on inputs/outputs.")
    provenance: dict[str, Any] = Field(default_factory=dict, description="Origin metadata (source, channel, prompt_ref).")
    timestamp: datetime = Field(..., description="UTC timestamp of action proposal.")
    task_id: str = Field(..., min_length=3, max_length=64, description="Task correlation ID registered via POST /api/tasks.")

    @field_validator("operation")
    @classmethod
    def normalize_operation(cls, value: str) -> str:
        return value.lower().strip()

    @field_validator("data_labels")
    @classmethod
    def validate_data_labels(cls, labels: list[str]) -> list[str]:
        cleaned: list[str] = []
        for label in labels:
            if not isinstance(label, str) or not label.strip():
                raise ValueError("All data_labels entries must be non-empty strings.")
            cleaned.append(label.strip().upper())
        return cleaned

    @field_validator("timestamp")
    @classmethod
    def ensure_utc_timestamp(cls, ts: datetime) -> datetime:
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc)
        return ts.astimezone(timezone.utc)

    @model_validator(mode="after")
    def validate_tool_operation_and_arguments(self) -> "CanonicalActionRequest":
        # 1. Validate operation for tool
        allowed_ops = TOOL_OPERATIONS.get(self.tool, frozenset())
        if self.operation not in allowed_ops:
            raise ValueError(
                f"Unsupported operation '{self.operation}' for tool '{self.tool.value}'. "
                f"Supported: {sorted(allowed_ops)}."
            )

        # 2. Reject privilege spoofing keys (recursively) and null bytes anywhere in arguments or provenance
        def _scan_container(obj: Any, container_name: str) -> None:
            if isinstance(obj, dict):
                for key, val in obj.items():
                    if str(key).lower() in PRIVILEGE_SPOOFING_KEYS:
                        raise ValueError(
                            f"Privilege escalation or identity override field '{key}' is prohibited in {container_name}."
                        )
                    _scan_container(val, container_name)
            elif isinstance(obj, list):
                for item in obj:
                    _scan_container(item, container_name)
            elif isinstance(obj, str) and "\x00" in obj:
                raise ValueError(f"Null byte is prohibited in {container_name}.")

        _scan_container(self.arguments, "arguments")
        _scan_container(self.provenance, "provenance")

        # 3. Validate expected argument keys and types for the tool
        allowed_args = TOOL_ALLOWED_ARGUMENTS[self.tool]
        for arg_name, arg_val in self.arguments.items():
            if arg_name not in allowed_args:
                raise ValueError(
                    f"Unexpected argument '{arg_name}' for tool '{self.tool.value}'. "
                    f"Allowed arguments: {sorted(allowed_args.keys())}."
                )
            expected_type = allowed_args[arg_name]
            # Note: bool is a subclass of int in Python; guard against bool passed for int
            if expected_type is int and isinstance(arg_val, bool):
                raise ValueError(f"Invalid type for argument '{arg_name}': expected int, got bool.")
            if not isinstance(arg_val, expected_type):
                raise ValueError(
                    f"Invalid type for argument '{arg_name}': expected {expected_type}, got {type(arg_val).__name__}."
                )

        # 4. Tool-specific structural argument constraints
        if self.tool == ToolEnum.FILE:
            if "max_bytes" in self.arguments and self.arguments["max_bytes"] <= 0:
                raise ValueError("Argument 'max_bytes' must be positive.")

        elif self.tool == ToolEnum.EMAIL:
            for required_key in ("to", "subject", "body"):
                if required_key not in self.arguments:
                    raise ValueError(f"Missing required email argument '{required_key}'.")
            if "attachments" in self.arguments and not all(
                isinstance(item, str) and item.strip() for item in self.arguments["attachments"]
            ):
                raise ValueError("All email attachments must be non-empty strings.")
            if "cc" in self.arguments and not all(isinstance(item, str) for item in self.arguments["cc"]):
                raise ValueError("All email cc entries must be strings.")

        elif self.tool == ToolEnum.DATABASE:
            if not self.arguments.get("view") and not self.arguments.get("sql"):
                raise ValueError("Database action requires either 'view' or 'sql' in arguments.")
            if "limit" in self.arguments and self.arguments["limit"] <= 0:
                raise ValueError("Database argument 'limit' must be positive.")
            if "columns" in self.arguments and not all(isinstance(c, str) and c.strip() for c in self.arguments["columns"]):
                raise ValueError("All database columns must be non-empty strings.")

        elif self.tool == ToolEnum.SHELL:
            if not self.arguments.get("command", "").strip():
                raise ValueError("Shell action requires a non-empty 'command' string.")

        return self


class DimensionAssessment(BaseModel):
    """Evaluation result for one of the seven deterministic policy dimensions."""

    dimension: Literal["WHO", "WHAT", "WHERE", "WHY", "HOW_MUCH", "CONTEXT", "APPROVAL"]
    outcome: Literal["PASS", "DENY", "REQUIRE_APPROVAL", "INFO"]
    reason: str
    details: dict[str, Any] = Field(default_factory=dict)


class PolicyEvaluationResult(BaseModel):
    """Full 7-dimension deterministic policy decision."""

    decision: DecisionEnum
    reason: str
    matched_rule_ids: list[str] = Field(default_factory=list)
    dimensions: dict[str, DimensionAssessment]
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    extension_hooks: dict[str, Any] = Field(
        default_factory=dict,
        description="Reserved integration metadata (e.g. Member 3 ATEE/DTDE decoy extension point).",
    )


class ApprovalRequestResponse(BaseModel):
    """Approval artifact returned to Member 4 dashboard and Member 2 orchestrator."""

    approval_id: str
    request_id: str
    task_id: str
    session_id: str | None = None
    incident_id: str | None = None
    tenant_id: str | None = None
    principal: str
    agent_id: str
    tool: str
    operation: str
    resource: str
    action_details: dict[str, Any]
    action_digest: str | None = None
    consequence: str | None = None
    approver_context: str | None = None
    reason: str
    status: ApprovalStatusEnum
    created_at: datetime
    expires_at: datetime
    decided_by: str | None = None
    decided_at: datetime | None = None
    used_at: datetime | None = None


class ApprovalDecisionInput(BaseModel):
    """Human reviewer decision payload."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["APPROVED", "REJECTED"]
    comment: str | None = Field(default=None, max_length=500)


class ExecutionResult(BaseModel):
    """Controlled execution broker output."""

    executed: bool
    status: Literal["SUCCEEDED", "BLOCKED", "FAILED"]
    tool: str
    operation: str
    resource: str
    output: dict[str, Any] = Field(default_factory=dict)
    executed_at: datetime | None = None


class SecurityEvent(BaseModel):
    """Structured security event shared with Member 3 (ATEE/DTDE) and Member 4 (Audit/Dashboard)."""

    event_id: str
    event_type: str
    severity: Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    decision: DecisionEnum
    request_id: str
    task_id: str | None = None
    session_id: str | None = None
    approval_id: str | None = None
    principal: str
    agent_id: str
    tool: str
    operation: str
    resource: str
    reason: str
    dimensions: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime


class GatewayDecisionResponse(BaseModel):
    """Unified response returned by /api/agent/propose, /api/gateway/evaluate, and /api/gateway/execute."""

    request_id: str
    task_id: str
    principal: str
    role: RoleEnum
    decision: DecisionEnum
    effective_decision: str | None = None
    reason: str
    policy_evaluation: PolicyEvaluationResult
    approval: ApprovalRequestResponse | None = None
    execution: ExecutionResult | None = None
    security_event: SecurityEvent
    atee: dict[str, Any] | None = None
    dtde: dict[str, Any] | None = None


class GatewayExecuteRequest(BaseModel):
    """Payload for POST /api/gateway/execute."""

    model_config = ConfigDict(extra="forbid")

    action: CanonicalActionRequest
    approval_id: str | None = Field(default=None, min_length=3, max_length=64)


class LoginRequest(BaseModel):
    """Synthetic demonstration login credentials."""

    model_config = ConfigDict(extra="forbid")

    principal: str = Field(..., min_length=2, max_length=100)
    password: str = Field(..., min_length=4, max_length=128)


class LoginResponse(BaseModel):
    """Issued bearer token and server-resolved principal metadata."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    session_id: str
    principal: str
    display_name: str
    role: RoleEnum
    tenant_id: str
    expires_at: datetime


class PrincipalProfile(BaseModel):
    """Trusted server-resolved identity profile."""

    principal: str
    display_name: str
    role: RoleEnum
    tenant_id: str
    session_id: str


class TaskCreateRequest(BaseModel):
    """Payload for POST /api/tasks."""

    model_config = ConfigDict(extra="forbid")

    task_id: str | None = Field(default=None, min_length=3, max_length=64)
    title: str = Field(..., min_length=3, max_length=200)
    description: str = Field(default="", max_length=1000)
    allowed_tools: list[ToolEnum] = Field(default_factory=lambda: [ToolEnum.FILE, ToolEnum.EMAIL, ToolEnum.DATABASE, ToolEnum.GIT])
    allowed_resources: list[str] = Field(default_factory=list)


class TaskResponse(BaseModel):
    """Task metadata returned by POST /api/tasks."""

    task_id: str
    title: str
    description: str
    owner_principal: str
    tenant_id: str
    session_id: str | None = None
    allowed_tools: list[str]
    allowed_resources: list[str]
    status: str
    created_at: datetime


class PolicyRuleSchema(BaseModel):
    """Policy representation for GET /api/policies and POST /api/policies."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., min_length=3, max_length=64)
    name: str = Field(..., min_length=3, max_length=150)
    description: str = Field(..., min_length=3, max_length=500)
    tool: ToolEnum
    operation: str = Field(..., min_length=1, max_length=64)
    resource_pattern: str = Field(..., min_length=1, max_length=255)
    effect: DecisionEnum
    priority: int = Field(default=100, ge=1, le=1000)
    is_enabled: bool = True

    @field_validator("operation")
    @classmethod
    def validate_rule_operation(cls, value: str) -> str:
        return value.lower().strip()

    @model_validator(mode="after")
    def validate_rule_tool_op(self) -> "PolicyRuleSchema":
        if self.operation != "*" and self.operation not in TOOL_OPERATIONS[self.tool]:
            raise ValueError(f"Unsupported operation '{self.operation}' for tool '{self.tool.value}'.")
        return self


class HealthResponse(BaseModel):
    """Health check response."""

    status: Literal["healthy", "degraded"]
    service: str
    version: str
    database: Literal["connected", "error"]
    timestamp: datetime

