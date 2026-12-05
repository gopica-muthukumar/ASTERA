"""Shared integration decision vocabulary and gateway response contracts."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Decision(StrEnum):
    """Canonical decision vocabulary shared across all four modules.

    DENY_WITH_DECOY is a distinct DTDE (Member 3) denial response and must
    never be treated as ALLOW.
    """

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY_WITH_DECOY = "DENY_WITH_DECOY"


class GatewayResponse(BaseModel):
    """Response returned by Member 1's policy gateway (and Member 3 DTDE if enabled)."""

    request_id: str = Field(..., min_length=1)
    decision: Decision
    reason: str = Field(..., min_length=1)
    policy_id: str | None = None
    approval_id: str | None = None
    result: Any | None = Field(
        default=None,
        description="Synthetic tool execution payload returned only when decision == ALLOW.",
    )
    decoy_payload: Any | None = Field(
        default=None,
        description="Synthetic decoy payload returned only when decision == DENY_WITH_DECOY and DTDE is enabled.",
    )
    session_suspended: bool = False
    decided_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ApprovalStatusResponse(BaseModel):
    """Status returned when polling Member 1's gateway for a held REQUIRE_APPROVAL action."""

    approval_id: str = Field(..., min_length=1)
    request_id: str = Field(..., min_length=1)
    decision: Decision
    reason: str = Field(..., min_length=1)
    result: Any | None = None
    decoy_payload: Any | None = None
    decided_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
