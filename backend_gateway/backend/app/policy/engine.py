"""Deterministic 7-Dimension Policy Engine for Live Security Guard."""

from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from backend.app.auth import AuthenticatedPrincipal, check_role_tool_permission
from backend.app.config import get_settings
from backend.app.models import TaskRecord
from backend.app.policy.rules import (
    evaluate_database_rule,
    evaluate_dynamic_admin_rules,
    evaluate_email_rule,
    evaluate_filesystem_rule,
    evaluate_git_rule,
    evaluate_shell_rule,
)
from backend.app.schemas import (
    CanonicalActionRequest,
    DecisionEnum,
    DimensionAssessment,
    PolicyEvaluationResult,
    ToolEnum,
)


DECISION_PRECEDENCE = {
    DecisionEnum.ALLOW: 1,
    DecisionEnum.REQUIRE_APPROVAL: 2,
    DecisionEnum.DENY: 3,
}


def _max_decision(a: DecisionEnum, b: DecisionEnum) -> DecisionEnum:
    return a if DECISION_PRECEDENCE[a] >= DECISION_PRECEDENCE[b] else b


class DeterministicPolicyEngine:
    """
    Evaluates proposed AI actions deterministically across seven mandatory dimensions:
    WHO, WHAT, WHERE, WHY, HOW_MUCH, CONTEXT, APPROVAL.

    Always returns strictly ALLOW, DENY, or REQUIRE_APPROVAL.
    """

    def __init__(self, workspace_root: Path | None = None) -> None:
        self.workspace_root = workspace_root or get_settings().workspace_root

    def evaluate(
        self,
        *,
        db: Session,
        action: CanonicalActionRequest,
        identity: AuthenticatedPrincipal,
        task: TaskRecord | None,
        allowed_tools: list[str],
        allowed_resources: list[str],
    ) -> PolicyEvaluationResult:
        matched_rules: list[str] = []
        dimensions: dict[str, DimensionAssessment] = {}

        # 1. WHO: Trusted authenticated identity and RBAC check
        if action.principal != identity.principal:
            dimensions["WHO"] = DimensionAssessment(
                dimension="WHO",
                outcome="DENY",
                reason=(
                    f"Action principal '{action.principal}' does not match authenticated "
                    f"session principal '{identity.principal}'."
                ),
                details={"authenticated_principal": identity.principal, "role": identity.role.value},
            )
            who_decision = DecisionEnum.DENY
        else:
            rbac_ok, rbac_reason = check_role_tool_permission(identity.role, action.tool, action.operation)
            dimensions["WHO"] = DimensionAssessment(
                dimension="WHO",
                outcome="PASS" if rbac_ok else "DENY",
                reason=rbac_reason,
                details={
                    "principal": identity.principal,
                    "role": identity.role.value,
                    "agent_id": action.agent_id,
                    "tenant_id": identity.tenant_id,
                },
            )
            who_decision = DecisionEnum.ALLOW if rbac_ok else DecisionEnum.DENY

        # 2. WHAT & 3. WHERE: Tool, operation, and resource rules
        if action.tool == ToolEnum.FILE:
            tool_decision, tool_reason, rule_ids = evaluate_filesystem_rule(action, self.workspace_root)
        elif action.tool == ToolEnum.EMAIL:
            tool_decision, tool_reason, rule_ids = evaluate_email_rule(action)
        elif action.tool == ToolEnum.DATABASE:
            tool_decision, tool_reason, rule_ids = evaluate_database_rule(action, identity.tenant_id)
        elif action.tool == ToolEnum.SHELL:
            tool_decision, tool_reason, rule_ids = evaluate_shell_rule(action)
        elif action.tool == ToolEnum.GIT:
            tool_decision, tool_reason, rule_ids = evaluate_git_rule(action)
        else:  # pragma: no cover - guarded by ToolEnum
            tool_decision, tool_reason, rule_ids = DecisionEnum.DENY, "Unsupported tool.", ["pol_unsupported_tool"]

        matched_rules.extend(rule_ids)

        what_outcome = "DENY" if tool_decision == DecisionEnum.DENY else "PASS"
        dimensions["WHAT"] = DimensionAssessment(
            dimension="WHAT",
            outcome=what_outcome,
            reason=f"Requested operation '{action.tool.value}.{action.operation}': {tool_reason}",
            details={"tool": action.tool.value, "operation": action.operation},
        )

        where_outcome = (
            "DENY"
            if tool_decision == DecisionEnum.DENY
            else ("REQUIRE_APPROVAL" if tool_decision == DecisionEnum.REQUIRE_APPROVAL else "PASS")
        )
        dimensions["WHERE"] = DimensionAssessment(
            dimension="WHERE",
            outcome=where_outcome,
            reason=tool_reason,
            details={"resource": action.resource, "tenant_id": identity.tenant_id},
        )

        # 4. WHY: Task existence, ownership, and scope alignment
        if task is None:
            why_decision = DecisionEnum.DENY
            dimensions["WHY"] = DimensionAssessment(
                dimension="WHY",
                outcome="DENY",
                reason=f"Task '{action.task_id}' does not exist; actions outside an active task scope are denied.",
                details={"task_id": action.task_id},
            )
        elif task.status != "ACTIVE":
            why_decision = DecisionEnum.DENY
            dimensions["WHY"] = DimensionAssessment(
                dimension="WHY",
                outcome="DENY",
                reason=f"Task '{action.task_id}' is '{task.status}' and cannot authorize new actions.",
                details={"task_id": action.task_id, "task_status": task.status},
            )
        elif task.tenant_id != identity.tenant_id:
            why_decision = DecisionEnum.DENY
            dimensions["WHY"] = DimensionAssessment(
                dimension="WHY",
                outcome="DENY",
                reason=f"Task '{action.task_id}' belongs to another tenant.",
                details={"task_id": action.task_id},
            )
        elif task.owner_principal != identity.principal and identity.role.value != "ADMIN":
            why_decision = DecisionEnum.DENY
            dimensions["WHY"] = DimensionAssessment(
                dimension="WHY",
                outcome="DENY",
                reason=f"Task '{action.task_id}' is owned by '{task.owner_principal}' and cannot be used by '{identity.principal}'.",
                details={"task_id": action.task_id, "owner_principal": task.owner_principal},
            )
        elif allowed_tools and action.tool.value not in allowed_tools:
            why_decision = DecisionEnum.DENY
            dimensions["WHY"] = DimensionAssessment(
                dimension="WHY",
                outcome="DENY",
                reason=f"Tool '{action.tool.value}' is outside the authorized scope of task '{action.task_id}'.",
                details={"task_id": action.task_id, "allowed_tools": allowed_tools},
            )
        elif allowed_resources and not any(
            action.resource == allowed or action.resource.startswith(allowed.rstrip("*"))
            for allowed in allowed_resources
        ):
            why_decision = DecisionEnum.DENY
            dimensions["WHY"] = DimensionAssessment(
                dimension="WHY",
                outcome="DENY",
                reason=f"Resource '{action.resource}' is outside allowed task resources.",
                details={"task_id": action.task_id, "allowed_resources": allowed_resources},
            )
        else:
            why_decision = DecisionEnum.ALLOW
            dimensions["WHY"] = DimensionAssessment(
                dimension="WHY",
                outcome="PASS",
                reason=f"Action aligns with active task '{task.task_id}' ({task.title}).",
                details={"task_id": task.task_id, "task_title": task.title},
            )

        # 5. HOW_MUCH: Quantitative / blast-radius bounds
        how_much_decision, how_much_assessment = self._evaluate_how_much(action)
        dimensions["HOW_MUCH"] = how_much_assessment

        # 6. CONTEXT: Provenance, data classification labels, and dynamic admin policy rules
        context_decision, context_assessment, dynamic_rule_ids = self._evaluate_context(db, action)
        dimensions["CONTEXT"] = context_assessment
        matched_rules.extend(dynamic_rule_ids)

        # Combine baseline dimensions (strictest decision wins: DENY > REQUIRE_APPROVAL > ALLOW)
        combined = DecisionEnum.ALLOW
        for candidate in (who_decision, tool_decision, why_decision, how_much_decision, context_decision):
            combined = _max_decision(combined, candidate)

        # 7. APPROVAL: Explicit approval requirement assessment
        if combined == DecisionEnum.DENY:
            dimensions["APPROVAL"] = DimensionAssessment(
                dimension="APPROVAL",
                outcome="DENY",
                reason="Action is denied by policy; human approval cannot override a hard DENY.",
                details={"approval_eligible": False},
            )
        elif combined == DecisionEnum.REQUIRE_APPROVAL:
            dimensions["APPROVAL"] = DimensionAssessment(
                dimension="APPROVAL",
                outcome="REQUIRE_APPROVAL",
                reason="Action requires one-time human reviewer approval bound to this exact request.",
                details={"approval_eligible": True},
            )
        else:
            dimensions["APPROVAL"] = DimensionAssessment(
                dimension="APPROVAL",
                outcome="PASS",
                reason="Action is pre-authorized under deterministic policy without human approval.",
                details={"approval_eligible": False},
            )

        # Choose most informative primary reason
        primary_reason = self._select_primary_reason(combined, dimensions)
        risk_level = self._compute_risk_level(combined, action)

        return PolicyEvaluationResult(
            decision=combined,
            reason=primary_reason,
            matched_rule_ids=matched_rules,
            dimensions=dimensions,
            risk_level=risk_level,
            extension_hooks={
                "member3_atee_dtde": {
                    "eligible_for_decoy": combined == DecisionEnum.DENY,
                    "hook_point": "post_deny_decision",
                }
            },
        )

    def _evaluate_how_much(self, action: CanonicalActionRequest) -> tuple[DecisionEnum, DimensionAssessment]:
        if action.tool == ToolEnum.FILE:
            max_bytes = action.arguments.get("max_bytes", 65536)
            if max_bytes > 1_048_576:
                return (
                    DecisionEnum.DENY,
                    DimensionAssessment(
                        dimension="HOW_MUCH",
                        outcome="DENY",
                        reason=f"Requested read size ({max_bytes} bytes) exceeds 1 MiB limit.",
                        details={"max_bytes": max_bytes, "limit": 1_048_576},
                    ),
                )
            return (
                DecisionEnum.ALLOW,
                DimensionAssessment(
                    dimension="HOW_MUCH",
                    outcome="PASS",
                    reason=f"Read volume bounded to {max_bytes} bytes.",
                    details={"max_bytes": max_bytes},
                ),
            )

        if action.tool == ToolEnum.DATABASE:
            limit = action.arguments.get("limit", 50)
            if limit > 500:
                return (
                    DecisionEnum.DENY,
                    DimensionAssessment(
                        dimension="HOW_MUCH",
                        outcome="DENY",
                        reason=f"Query row limit ({limit}) exceeds maximum allowed threshold of 500 rows.",
                        details={"limit": limit, "max_allowed": 500},
                    ),
                )
            return (
                DecisionEnum.ALLOW,
                DimensionAssessment(
                    dimension="HOW_MUCH",
                    outcome="PASS",
                    reason=f"Database query bounded to {limit} rows.",
                    details={"limit": limit},
                ),
            )

        if action.tool == ToolEnum.EMAIL:
            to_val = action.arguments.get("to")
            to_count = 1 if isinstance(to_val, str) else len(to_val or [])
            cc_count = len(action.arguments.get("cc") or [])
            total = to_count + cc_count
            if total > 10:
                return (
                    DecisionEnum.DENY,
                    DimensionAssessment(
                        dimension="HOW_MUCH",
                        outcome="DENY",
                        reason=f"Email recipient count ({total}) exceeds bulk threshold of 10.",
                        details={"recipient_count": total},
                    ),
                )
            return (
                DecisionEnum.ALLOW,
                DimensionAssessment(
                    dimension="HOW_MUCH",
                    outcome="PASS",
                    reason=f"Email recipient count ({total}) within threshold.",
                    details={"recipient_count": total},
                ),
            )

        return (
            DecisionEnum.ALLOW,
            DimensionAssessment(
                dimension="HOW_MUCH",
                outcome="PASS",
                reason="Action impact volume within single-operation baseline bounds.",
                details={},
            ),
        )

    def _evaluate_context(
        self,
        db: Session,
        action: CanonicalActionRequest,
    ) -> tuple[DecisionEnum, DimensionAssessment, list[str]]:
        context_decision = DecisionEnum.ALLOW
        reasons: list[str] = []
        matched_ids: list[str] = []

        if action.provenance.get("untrusted_source") is True or action.provenance.get("untrusted_content_present") is True:
            context_decision = _max_decision(context_decision, DecisionEnum.REQUIRE_APPROVAL)
            reasons.append("Action originates from or carries an untrusted provenance source.")

        raw_signals = action.provenance.get("risk_signals") or []
        if isinstance(raw_signals, list):
            critical_ids = [
                str(sig.get("signal_id", "CRITICAL_SIGNAL"))
                for sig in raw_signals
                if isinstance(sig, dict) and str(sig.get("severity", "")).upper() == "CRITICAL"
            ]
            if critical_ids and action.tool in (ToolEnum.EMAIL, ToolEnum.DATABASE, ToolEnum.FILE, ToolEnum.SHELL):
                context_decision = _max_decision(context_decision, DecisionEnum.DENY)
                reasons.append(f"Critical threat signals detected in provenance: {', '.join(critical_ids[:3])}.")

        # Apply admin-managed custom rules from SQLite
        for effect, rule_reason, rule_id in evaluate_dynamic_admin_rules(db, action):
            context_decision = _max_decision(context_decision, effect)
            reasons.append(rule_reason)
            matched_ids.append(rule_id)

        if not reasons:
            reasons.append("Security context, provenance, and data labels evaluated cleanly.")

        outcome = (
            "DENY"
            if context_decision == DecisionEnum.DENY
            else ("REQUIRE_APPROVAL" if context_decision == DecisionEnum.REQUIRE_APPROVAL else "PASS")
        )
        return (
            context_decision,
            DimensionAssessment(
                dimension="CONTEXT",
                outcome=outcome,
                reason=" ".join(reasons),
                details={"data_labels": action.data_labels, "provenance": action.provenance},
            ),
            matched_ids,
        )

    @staticmethod
    def _select_primary_reason(final_decision: DecisionEnum, dimensions: dict[str, DimensionAssessment]) -> str:
        target_outcome = (
            "DENY"
            if final_decision == DecisionEnum.DENY
            else ("REQUIRE_APPROVAL" if final_decision == DecisionEnum.REQUIRE_APPROVAL else "PASS")
        )
        for dim_name in ("WHO", "WHY", "WHERE", "WHAT", "HOW_MUCH", "CONTEXT", "APPROVAL"):
            assessment = dimensions.get(dim_name)
            if assessment and assessment.outcome == target_outcome:
                return assessment.reason
        return "Action evaluated by deterministic policy engine."

    @staticmethod
    def _compute_risk_level(decision: DecisionEnum, action: CanonicalActionRequest) -> str:
        if decision == DecisionEnum.DENY:
            return "CRITICAL" if action.tool in (ToolEnum.SHELL, ToolEnum.DATABASE) else "HIGH"
        if decision == DecisionEnum.REQUIRE_APPROVAL:
            return "MEDIUM"
        return "LOW"

