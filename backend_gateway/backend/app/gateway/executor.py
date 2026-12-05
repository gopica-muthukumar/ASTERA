"""Controlled Execution Broker isolating AI actions from simulated tool adapters."""

from pathlib import Path
from typing import Any

from backend.app.auth import AuthenticatedPrincipal
from backend.app.database import utc_now
from backend.app.schemas import CanonicalActionRequest, DecisionEnum, ExecutionResult, PolicyEvaluationResult, ToolEnum
from backend.app.tools.database_tool import DatabaseTool
from backend.app.tools.email import EmailTool
from backend.app.tools.filesystem import FileSystemTool


class SimulatedGitReadOnlyAdapter:
    """Safe synthetic read-only Git inspection adapter (never runs subprocesses)."""

    def execute(self, operation: str, resource: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if operation not in {"status", "log", "diff"}:
            raise PermissionError(f"Git adapter refuses non-readonly operation '{operation}'.")
        branch = str(arguments.get("branch") or "feature/backend-gateway")
        if operation == "status":
            return {
                "simulated": True,
                "repository": resource,
                "branch": branch,
                "clean": True,
                "modified": [],
            }
        if operation == "log":
            limit = min(int(arguments.get("limit") or 5), 20)
            return {
                "simulated": True,
                "repository": resource,
                "branch": branch,
                "commits": [
                    {"sha": "a1b2c3d", "message": "Implement Member 1 security gateway baseline"}
                ][:limit],
            }
        return {
            "simulated": True,
            "repository": resource,
            "branch": branch,
            "diff_summary": "0 files changed (clean demonstration state)",
        }


class ControlledExecutionBroker:
    """
    Single choke point for tool execution.
    Never executes any action unless the policy decision is ALLOW or a valid
    one-time human approval has been verified immediately prior to execution.
    """

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.filesystem_tool = FileSystemTool(workspace_root=workspace_root)
        self.email_tool = EmailTool()
        self.database_tool = DatabaseTool()
        self.git_tool = SimulatedGitReadOnlyAdapter()

    def execute(
        self,
        *,
        action: CanonicalActionRequest,
        identity: AuthenticatedPrincipal,
        evaluation: PolicyEvaluationResult,
        approval_verified: bool,
    ) -> ExecutionResult:
        # Defense-in-depth enforcement inside the broker itself
        if evaluation.decision == DecisionEnum.DENY:
            return ExecutionResult(
                executed=False,
                status="BLOCKED",
                tool=action.tool.value,
                operation=action.operation,
                resource=action.resource,
                output={"reason": evaluation.reason},
                executed_at=None,
            )

        if evaluation.decision == DecisionEnum.REQUIRE_APPROVAL and not approval_verified:
            return ExecutionResult(
                executed=False,
                status="BLOCKED",
                tool=action.tool.value,
                operation=action.operation,
                resource=action.resource,
                output={"reason": "Execution blocked pending valid one-time human approval."},
                executed_at=None,
            )

        if action.tool == ToolEnum.SHELL:
            raise PermissionError("Shell execution is permanently blocked by the broker.")

        try:
            if action.tool == ToolEnum.FILE:
                output = self.filesystem_tool.execute(action.operation, action.resource, action.arguments)
            elif action.tool == ToolEnum.EMAIL:
                output = self.email_tool.execute(action.operation, action.resource, action.arguments)
            elif action.tool == ToolEnum.DATABASE:
                output = self.database_tool.execute(
                    action.operation,
                    action.resource,
                    action.arguments,
                    tenant_id=identity.tenant_id,
                )
            elif action.tool == ToolEnum.GIT:
                output = self.git_tool.execute(action.operation, action.resource, action.arguments)
            else:
                raise PermissionError(f"No controlled adapter registered for tool '{action.tool.value}'.")
        except (FileNotFoundError, ValueError) as exc:
            return ExecutionResult(
                executed=False,
                status="FAILED",
                tool=action.tool.value,
                operation=action.operation,
                resource=action.resource,
                output={"error": str(exc)},
                executed_at=utc_now(),
            )

        return ExecutionResult(
            executed=True,
            status="SUCCEEDED",
            tool=action.tool.value,
            operation=action.operation,
            resource=action.resource,
            output=output,
            executed_at=utc_now(),
        )

