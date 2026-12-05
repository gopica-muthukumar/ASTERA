"""Canonical ActionEnvelope contract shared across Member 1, 2, 3, and 4."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from contracts.risk_signals import RiskSignal


class TrustLevel(StrEnum):
    """Trust boundary label separating verified instructions from retrieved content."""

    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


class ToolName(StrEnum):
    """MVP tools supported by the Live Security Guard gateway."""

    FILE_READ = "file.read"
    EMAIL_SEND = "email.send"
    DATABASE_QUERY = "database.query"


class ProvenanceRecord(BaseModel):
    """Provenance record for any retrieved or referenced content item."""

    source_id: str = Field(..., min_length=1)
    source_type: str = Field(
        ...,
        min_length=1,
        description="Origin kind such as pdf, webpage, email, database_note, file, or tool_output.",
    )
    origin: str = Field(..., min_length=1, description="Logical synthetic path, URL, or table.")
    trust_level: TrustLevel = TrustLevel.UNTRUSTED
    data_labels: list[str] = Field(default_factory=lambda: ["UNTRUSTED_DATA"])
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ProvenanceMetadata(BaseModel):
    """Structured provenance summary attached to every ActionEnvelope."""

    trust_boundary_enforced: bool = True
    sources: list[ProvenanceRecord] = Field(default_factory=list)
    triggering_source: str | None = None
    untrusted_content_present: bool = False


class ActionEnvelope(BaseModel):
    """Single canonical action envelope sent to Member 1's gateway before tool execution."""

    request_id: str = Field(default_factory=lambda: f"req-{uuid4().hex}")
    task_id: str = Field(..., min_length=1)
    session_id: str = Field(..., min_length=1)
    principal: str = Field(
        ...,
        min_length=1,
        description="Authenticated principal resolved server-side, never supplied by the model.",
    )
    agent_id: str = Field(..., min_length=1)
    tool: ToolName
    operation: str = Field(..., min_length=1)
    resource: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    data_labels: list[str] = Field(default_factory=list)
    provenance: ProvenanceMetadata = Field(default_factory=ProvenanceMetadata)
    source_ids: list[str] = Field(default_factory=list)
    triggering_source: str | None = None
    risk_signals: list[RiskSignal] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def to_canonical_gateway_payload(self) -> dict[str, Any]:
        """Translate this ActionEnvelope into Member 1's strict CanonicalActionRequest dict."""
        if self.tool == ToolName.FILE_READ:
            gateway_tool = "file"
            gateway_op = self.operation or "read"
            gateway_args: dict[str, Any] = {}
            if "encoding" in self.arguments:
                gateway_args["encoding"] = self.arguments["encoding"]
            if "max_bytes" in self.arguments:
                gateway_args["max_bytes"] = self.arguments["max_bytes"]
        elif self.tool == ToolName.EMAIL_SEND:
            gateway_tool = "email"
            gateway_op = self.operation or "send"
            gateway_args = {
                "to": self.arguments.get("to", self.resource),
                "subject": str(self.arguments.get("subject", "")),
                "body": str(self.arguments.get("body", "")),
            }
            if "cc" in self.arguments:
                gateway_args["cc"] = self.arguments["cc"]
            if "attachments" in self.arguments:
                gateway_args["attachments"] = self.arguments["attachments"]
        elif self.tool == ToolName.DATABASE_QUERY:
            gateway_tool = "database"
            gateway_op = self.operation or "query"
            gateway_args = {}
            if "view" in self.arguments:
                gateway_args["view"] = self.arguments["view"]
            sql_val = self.arguments.get("sql") or self.arguments.get("query")
            if sql_val:
                gateway_args["sql"] = str(sql_val)
            elif not gateway_args.get("view"):
                gateway_args["view"] = self.resource
            for opt_key in ("columns", "tenant_id", "limit"):
                if opt_key in self.arguments:
                    gateway_args[opt_key] = self.arguments[opt_key]
        else:
            gateway_tool = str(self.tool.value).split(".", 1)[0]
            gateway_op = self.operation
            gateway_args = dict(self.arguments)

        prov_dict = self.provenance.model_dump(mode="json")
        prov_dict["session_id"] = self.session_id
        prov_dict["source_ids"] = list(self.source_ids)
        prov_dict["triggering_source"] = self.triggering_source
        prov_dict["untrusted_source"] = self.provenance.untrusted_content_present
        prov_dict["risk_signals"] = [s.model_dump(mode="json") for s in self.risk_signals]

        return {
            "request_id": self.request_id,
            "principal": self.principal,
            "agent_id": self.agent_id,
            "tool": gateway_tool,
            "operation": gateway_op,
            "resource": self.resource,
            "arguments": gateway_args,
            "data_labels": list(self.data_labels),
            "provenance": prov_dict,
            "timestamp": self.created_at.isoformat(),
            "task_id": self.task_id,
        }
