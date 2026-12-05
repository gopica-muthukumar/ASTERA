"""Pre-policy structural validation and task-scope lookup for incoming actions."""

import json
from dataclasses import dataclass

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.app.auth import AuthenticatedPrincipal
from backend.app.models import TaskRecord
from backend.app.schemas import CanonicalActionRequest


@dataclass
class ValidatedActionContext:
    """Validated action paired with resolved server-side task context."""

    action: CanonicalActionRequest
    task: TaskRecord | None
    allowed_tools: list[str]
    allowed_resources: list[str]


class ActionValidator:
    """Validates canonical action structure, identity binding, and task context."""

    def validate_and_load_context(
        self,
        db: Session,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
        *,
        strict_identity_match: bool = True,
    ) -> ValidatedActionContext:
        # Null byte check across resource and string arguments
        if "\x00" in action.resource:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Malformed resource path: null byte detected.",
            )

        if strict_identity_match and action.principal != identity.principal:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Identity mismatch: action principal '{action.principal}' does not match "
                    f"authenticated principal '{identity.principal}'."
                ),
            )

        task = db.query(TaskRecord).filter_by(task_id=action.task_id).first()
        allowed_tools: list[str] = []
        allowed_resources: list[str] = []
        if task is not None:
            allowed_tools = json.loads(task.allowed_tools_json or "[]")
            allowed_resources = json.loads(task.allowed_resources_json or "[]")

        return ValidatedActionContext(
            action=action,
            task=task,
            allowed_tools=allowed_tools,
            allowed_resources=allowed_resources,
        )

