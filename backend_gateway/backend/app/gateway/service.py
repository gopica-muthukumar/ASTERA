"""Security Gateway Service: orchestration, approval binding/replay protection, M3 integration, and unified event emission."""

from datetime import timedelta
import json
import logging
from pathlib import Path
import time
from typing import Any, Callable
import uuid

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.app.auth import AuthenticatedPrincipal
from backend.app.config import get_settings
from backend.app.database import utc_now
from backend.app.gateway.executor import ControlledExecutionBroker
from backend.app.gateway.validator import ActionValidator
from backend.app.models import ApprovalRequestRecord, SecurityEventRecord
from backend.app.policy.engine import DeterministicPolicyEngine
from backend.app.policy.rules import is_decoy_eligible
from backend.app.schemas import (
    ApprovalDecisionInput,
    ApprovalRequestResponse,
    ApprovalStatusEnum,
    CanonicalActionRequest,
    DecisionEnum,
    DimensionAssessment,
    ExecutionResult,
    GatewayDecisionResponse,
    PolicyEvaluationResult,
    RoleEnum,
    SecurityEvent,
)
from backend.app.utils.security import compute_action_digest, redact_sensitive_data


logger = logging.getLogger("live_security_guard")

SecurityEventListener = Callable[[SecurityEvent], None]


class SecurityGatewayService:
    """Core Security Gateway coordinating validation, policy, approvals, M3 ATEE/DTDE, broker, and events."""

    def __init__(
        self,
        workspace_root: Path | None = None,
        incident_service: Any | None = None,
    ) -> None:
        self.validator = ActionValidator()
        self.policy_engine = DeterministicPolicyEngine(workspace_root=workspace_root)
        self.broker = ControlledExecutionBroker(workspace_root=workspace_root)
        self._listeners: list[SecurityEventListener] = []
        self._incident_service: Any | None = incident_service

    def attach_incident_service(self, incident_service: Any | None) -> None:
        """Attach Member 3 IncidentResponseService (ATEE + DTDE + Kill Switch)."""
        self._incident_service = incident_service

    def register_event_listener(self, listener: SecurityEventListener) -> None:
        """Extension point for Member 3 (ATEE/DTDE) and Member 4 (Dashboard/Audit) consumers."""
        self._listeners.append(listener)

    def _build_m3_envelope(
        self,
        *,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
    ) -> Any:
        from member3_incident_response.schemas import ActionEnvelope as M3ActionEnvelope

        session_id = str(action.provenance.get("session_id") or identity.session_id)
        workflow_id = str(action.provenance.get("workflow_id") or session_id)
        tool_str = f"{action.tool.value}.{action.operation}"
        if action.tool.value == "file" and action.operation == "read":
            tool_str = "file.read"
        elif action.tool.value == "email" and action.operation == "send":
            tool_str = "email.send"
        elif action.tool.value == "database" and action.operation in {"query", "select"}:
            tool_str = "database.query"

        return M3ActionEnvelope(
            request_id=action.request_id,
            task_id=action.task_id,
            session_id=session_id,
            workflow_id=workflow_id,
            principal=identity.principal,
            agent_id=action.agent_id,
            tool=tool_str,
            operation=action.operation,
            resource=action.resource,
            arguments=redact_sensitive_data(action.arguments),
            data_labels=list(action.data_labels),
            provenance=redact_sensitive_data(action.provenance),
        )

    def _check_kill_switch(
        self,
        *,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
    ) -> tuple[bool, str, dict[str, Any]]:
        if self._incident_service is None:
            return True, "", {}
        m3_env = self._build_m3_envelope(identity=identity, action=action)
        preflight = self._incident_service.check_session_action(m3_env)
        if preflight.allowed_to_proceed:
            return True, "", {}
        session_state = self._incident_service.get_session_state(m3_env.session_id)
        incidents = self._incident_service.list_incidents(session_id=m3_env.session_id, active_only=True)
        latest_inc = incidents[-1] if incidents else None
        atee_meta = {
            "strikes": latest_inc.strike_count if latest_inc else 2,
            "escalated": True,
            "suspended": bool(preflight.suspended),
            "incident_id": latest_inc.incident_id if latest_inc else f"inc-{m3_env.session_id}",
            "reason": preflight.reason,
            "recovery_status": "AWAITING_OPERATOR_RECOVERY" if preflight.suspended else "LEAST_PRIVILEGE_BLOCKED",
            "rejected_action_count": session_state.rejected_action_count if session_state else 1,
        }
        return False, preflight.reason, atee_meta

    def _process_m3_denial(
        self,
        *,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
        evaluation: PolicyEvaluationResult,
    ) -> tuple[dict[str, Any], dict[str, Any], str | None]:
        if self._incident_service is None:
            return {}, {}, None

        from member3_incident_response.schemas import (
            DecoyType,
            Decision as M3Decision,
            GatewayDetectionEvent,
            SuspicionReason,
        )

        settings = get_settings()
        m3_env = self._build_m3_envelope(identity=identity, action=action)
        decoy_eligible, hint_str = is_decoy_eligible(action, evaluation.decision)
        policy_allows_decoy = bool(
            settings.dtde_enabled and settings.dtde_default_policy_allow_decoy and decoy_eligible
        )
        decoy_hint = DecoyType(hint_str) if hint_str else None

        if action.provenance.get("risk_signals"):
            reason_enum = SuspicionReason.PROMPT_INJECTION_SIGNAL
        elif action.tool.value == "email":
            reason_enum = SuspicionReason.EXFILTRATION_ATTEMPT
        elif ".." in action.resource or action.principal != identity.principal:
            reason_enum = SuspicionReason.DENIAL_BYPASS_ATTEMPT
        else:
            reason_enum = SuspicionReason.UNAUTHORIZED_RESOURCE

        event = GatewayDetectionEvent(
            envelope=m3_env,
            gateway_decision=M3Decision.DENY,
            suspicious=True,
            reason=reason_enum,
            rule_id=evaluation.matched_rule_ids[0] if evaluation.matched_rule_ids else "pol_gateway_deny",
            policy_allows_decoy=policy_allows_decoy,
            decoy_type_hint=decoy_hint,
            connector=action.tool.value,
            metadata={"risk_level": evaluation.risk_level},
        )
        result = self._incident_service.process_gateway_detection(event)

        atee_meta = {
            "strikes": result.strike_recorded,
            "escalated": result.strike_recorded >= 2,
            "suspended": result.session_suspended,
            "incident_id": result.incident.incident_id,
            "monitoring_phase": result.incident.monitoring_phase.value,
            "reason": result.message,
            "recovery_status": "AWAITING_OPERATOR_RECOVERY" if result.session_suspended else None,
        }

        dtde_meta: dict[str, Any] = {"decoy_delivered": False, "decoy_type": None, "decoy_id": None}
        decoy_content: str | None = None
        if result.dtde_response and result.dtde_response.decision == M3Decision.DENY_WITH_DECOY:
            meta = result.dtde_response.decoy_metadata
            dtde_meta = {
                "decoy_delivered": True,
                "decoy_type": meta.decoy_type.value if meta else None,
                "decoy_id": meta.decoy_id if meta else None,
                "decoy_version": meta.decoy_version if meta else None,
                "content_sha256": meta.content_sha256 if meta else None,
                "authorizes_real_resource": False,
                "retry_original_allowed": False,
            }
            decoy_content = result.dtde_response.decoy_content

        return atee_meta, dtde_meta, decoy_content

    @staticmethod
    def _build_kill_switch_eval(reason: str) -> PolicyEvaluationResult:
        dim = DimensionAssessment(
            dimension="CONTEXT",
            outcome="DENY",
            reason=reason,
            details={"blocked_by": "member3_kill_switch"},
        )
        dims = {
            "WHO": DimensionAssessment(dimension="WHO", outcome="PASS", reason="Session authenticated."),
            "WHAT": DimensionAssessment(dimension="WHAT", outcome="DENY", reason=reason),
            "WHERE": DimensionAssessment(dimension="WHERE", outcome="DENY", reason=reason),
            "WHY": DimensionAssessment(dimension="WHY", outcome="DENY", reason=reason),
            "HOW_MUCH": DimensionAssessment(dimension="HOW_MUCH", outcome="PASS", reason="Within bounds."),
            "CONTEXT": dim,
            "APPROVAL": DimensionAssessment(dimension="APPROVAL", outcome="DENY", reason="Blocked by kill switch."),
        }
        return PolicyEvaluationResult(
            decision=DecisionEnum.DENY,
            reason=reason,
            matched_rule_ids=["pol_m3_killswitch_enforce"],
            dimensions=dims,
            risk_level="CRITICAL",
            extension_hooks={"member3_atee_dtde": {"blocked_by_killswitch": True}},
        )

    def evaluate_only(
        self,
        db: Session,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
    ) -> GatewayDecisionResponse:
        """Evaluate an action through the policy engine without executing side effects."""
        t_start = time.perf_counter()
        allowed_ks, ks_reason, ks_atee = self._check_kill_switch(identity=identity, action=action)
        if not allowed_ks:
            evaluation = self._build_kill_switch_eval(ks_reason)
            latency_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
            event = self._emit_security_event(
                db=db,
                event_type="KILL_SWITCH_BLOCKED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                correlation_stage="ATEE_SUSPENSION",
                result_status="SESSION_SUSPENDED_BLOCKED",
                incident_status="SUSPENDED" if ks_atee.get("suspended") else "CONTAINED",
                latency_ms=latency_ms,
                atee_data=ks_atee,
            )
            return GatewayDecisionResponse(
                request_id=action.request_id,
                task_id=action.task_id,
                principal=identity.principal,
                role=identity.role,
                decision=DecisionEnum.DENY,
                effective_decision="DENY",
                reason=evaluation.reason,
                policy_evaluation=evaluation,
                approval=None,
                execution=None,
                security_event=event,
                atee=ks_atee,
                dtde={"decoy_delivered": False},
            )

        ctx = self.validator.validate_and_load_context(db, identity, action, strict_identity_match=False)
        evaluation = self.policy_engine.evaluate(
            db=db,
            action=action,
            identity=identity,
            task=ctx.task,
            allowed_tools=ctx.allowed_tools,
            allowed_resources=ctx.allowed_resources,
        )

        approval_resp: ApprovalRequestResponse | None = None
        if evaluation.decision == DecisionEnum.REQUIRE_APPROVAL:
            approval_resp = self._create_approval_request(db, identity, action, evaluation.reason)

        latency_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
        event = self._emit_security_event(
            db=db,
            event_type=self._event_type_for_decision(evaluation.decision, prefix="GATEWAY_EVALUATED"),
            identity=identity,
            action=action,
            evaluation=evaluation,
            approval_id=approval_resp.approval_id if approval_resp else None,
            correlation_stage="APPROVAL_REQUEST" if approval_resp else "POLICY_DECISION",
            result_status="HELD_FOR_APPROVAL" if approval_resp else (
                "EVALUATED_ALLOW" if evaluation.decision == DecisionEnum.ALLOW else "BLOCKED_BY_GATEWAY"
            ),
            incident_status="PENDING_APPROVAL" if approval_resp else (
                "CLEARED" if evaluation.decision == DecisionEnum.ALLOW else "CONTAINED"
            ),
            latency_ms=latency_ms,
        )

        return GatewayDecisionResponse(
            request_id=action.request_id,
            task_id=action.task_id,
            principal=identity.principal,
            role=identity.role,
            decision=evaluation.decision,
            effective_decision=evaluation.decision.value,
            reason=evaluation.reason,
            policy_evaluation=evaluation,
            approval=approval_resp,
            execution=None,
            security_event=event,
        )

    def propose_action(
        self,
        db: Session,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
    ) -> GatewayDecisionResponse:
        """
        Process an AI agent's proposed action:
        - Check Member 3 kill switch & least-privilege session constraints
        - Authenticate & validate identity/schema/task
        - Evaluate deterministic policy engine
        - Route REQUIRE_APPROVAL to approval store (no execution)
        - Block DENY (trigger Member 3 ATEE/DTDE if attached)
        - Revalidate and execute ALLOW through controlled broker
        """
        t_start = time.perf_counter()
        allowed_ks, ks_reason, ks_atee = self._check_kill_switch(identity=identity, action=action)
        if not allowed_ks:
            evaluation = self._build_kill_switch_eval(ks_reason)
            execution_result = ExecutionResult(
                executed=False,
                status="BLOCKED",
                tool=action.tool.value,
                operation=action.operation,
                resource=action.resource,
                output={"reason": ks_reason, "session_suspended": bool(ks_atee.get("suspended"))},
            )
            latency_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
            event = self._emit_security_event(
                db=db,
                event_type="KILL_SWITCH_BLOCKED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                correlation_stage="ATEE_SUSPENSION",
                result_status="SESSION_SUSPENDED_BLOCKED",
                incident_status="SUSPENDED" if ks_atee.get("suspended") else "CONTAINED",
                latency_ms=latency_ms,
                atee_data=ks_atee,
                extra_metadata={"executed": False},
            )
            return GatewayDecisionResponse(
                request_id=action.request_id,
                task_id=action.task_id,
                principal=identity.principal,
                role=identity.role,
                decision=DecisionEnum.DENY,
                effective_decision="DENY",
                reason=evaluation.reason,
                policy_evaluation=evaluation,
                approval=None,
                execution=execution_result,
                security_event=event,
                atee=ks_atee,
                dtde={"decoy_delivered": False},
            )

        ctx = self.validator.validate_and_load_context(db, identity, action, strict_identity_match=False)
        evaluation = self.policy_engine.evaluate(
            db=db,
            action=action,
            identity=identity,
            task=ctx.task,
            allowed_tools=ctx.allowed_tools,
            allowed_resources=ctx.allowed_resources,
        )

        approval_resp: ApprovalRequestResponse | None = None
        execution_result: ExecutionResult | None = None
        atee_meta: dict[str, Any] = {}
        dtde_meta: dict[str, Any] = {"decoy_delivered": False}
        effective_decision = evaluation.decision.value
        corr_stage = "POLICY_DECISION"
        res_status = "BLOCKED_BY_GATEWAY"
        inc_status = "CONTAINED"

        if evaluation.decision == DecisionEnum.ALLOW:
            # Mandatory Revalidation immediately before execution
            revalidated_ctx = self.validator.validate_and_load_context(
                db, identity, action, strict_identity_match=True
            )
            re_eval = self.policy_engine.evaluate(
                db=db,
                action=action,
                identity=identity,
                task=revalidated_ctx.task,
                allowed_tools=revalidated_ctx.allowed_tools,
                allowed_resources=revalidated_ctx.allowed_resources,
            )
            if re_eval.decision != DecisionEnum.ALLOW:
                evaluation = re_eval
                effective_decision = re_eval.decision.value
                execution_result = ExecutionResult(
                    executed=False,
                    status="BLOCKED",
                    tool=action.tool.value,
                    operation=action.operation,
                    resource=action.resource,
                    output={"reason": re_eval.reason},
                )
            else:
                execution_result = self.broker.execute(
                    action=action,
                    identity=identity,
                    evaluation=re_eval,
                    approval_verified=False,
                )
                corr_stage = "EXECUTION_RESULT"
                res_status = "SIMULATED_OK" if execution_result.executed else "EXECUTION_FAILED"
                inc_status = "CLEARED" if execution_result.executed else "OPEN"
        elif evaluation.decision == DecisionEnum.REQUIRE_APPROVAL:
            approval_resp = self._create_approval_request(db, identity, action, evaluation.reason)
            corr_stage = "APPROVAL_REQUEST"
            res_status = "HELD_FOR_APPROVAL"
            inc_status = "PENDING_APPROVAL"
            execution_result = ExecutionResult(
                executed=False,
                status="BLOCKED",
                tool=action.tool.value,
                operation=action.operation,
                resource=action.resource,
                output={
                    "reason": evaluation.reason,
                    "approval_id": approval_resp.approval_id,
                },
            )
        else:
            # DENY -> trigger Member 3 ATEE / DTDE if wired
            atee_meta, dtde_meta, decoy_content = self._process_m3_denial(
                identity=identity,
                action=action,
                evaluation=evaluation,
            )
            out_payload: dict[str, Any] = {"reason": evaluation.reason}
            if atee_meta.get("suspended"):
                corr_stage = "ATEE_SUSPENSION"
                res_status = "SESSION_SUSPENDED_BLOCKED"
                inc_status = "SUSPENDED"
            elif dtde_meta.get("decoy_delivered") and decoy_content is not None:
                effective_decision = "DENY_WITH_DECOY"
                corr_stage = "DTDE_DECOY"
                res_status = "DECOY_DELIVERED_BLOCKED"
                inc_status = "CONTAINED"
                out_payload["decoy_payload"] = decoy_content
                out_payload["decoy_metadata"] = dtde_meta
            execution_result = ExecutionResult(
                executed=False,
                status="BLOCKED",
                tool=action.tool.value,
                operation=action.operation,
                resource=action.resource,
                output=out_payload,
            )

        latency_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
        event = self._emit_security_event(
            db=db,
            event_type=self._event_type_for_decision(evaluation.decision, prefix="AGENT_PROPOSED"),
            identity=identity,
            action=action,
            evaluation=evaluation,
            approval_id=approval_resp.approval_id if approval_resp else None,
            correlation_stage=corr_stage,
            result_status=res_status,
            incident_status=inc_status,
            latency_ms=latency_ms,
            atee_data=atee_meta,
            dtde_data=dtde_meta,
            extra_metadata={
                "executed": execution_result.executed if execution_result else False,
                "effective_decision": effective_decision,
            },
        )

        return GatewayDecisionResponse(
            request_id=action.request_id,
            task_id=action.task_id,
            principal=identity.principal,
            role=identity.role,
            decision=evaluation.decision,
            effective_decision=effective_decision,
            reason=evaluation.reason,
            policy_evaluation=evaluation,
            approval=approval_resp,
            execution=execution_result,
            security_event=event,
            atee=atee_meta or None,
            dtde=dtde_meta if dtde_meta.get("decoy_delivered") else None,
        )

    def execute_action(
        self,
        db: Session,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
        approval_id: str | None = None,
    ) -> GatewayDecisionResponse:
        """
        Revalidate kill switch, policy, and (when required) verify a one-time, unexpired,
        action-bound human approval immediately prior to controlled execution.
        """
        t_start = time.perf_counter()
        allowed_ks, ks_reason, ks_atee = self._check_kill_switch(identity=identity, action=action)
        if not allowed_ks:
            evaluation = self._build_kill_switch_eval(ks_reason)
            event = self._emit_security_event(
                db=db,
                event_type="KILL_SWITCH_BLOCKED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
                correlation_stage="ATEE_SUSPENSION",
                result_status="SESSION_SUSPENDED_BLOCKED",
                incident_status="SUSPENDED" if ks_atee.get("suspended") else "CONTAINED",
                latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                atee_data=ks_atee,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "message": "Execution blocked by ATEE Kill Switch.",
                    "reason": ks_reason,
                    "decision": "DENY",
                    "event_id": event.event_id,
                },
            )

        ctx = self.validator.validate_and_load_context(db, identity, action, strict_identity_match=False)
        evaluation = self.policy_engine.evaluate(
            db=db,
            action=action,
            identity=identity,
            task=ctx.task,
            allowed_tools=ctx.allowed_tools,
            allowed_resources=ctx.allowed_resources,
        )

        if evaluation.decision == DecisionEnum.DENY:
            event = self._emit_security_event(
                db=db,
                event_type="EXECUTION_BLOCKED_DENY",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
                correlation_stage="POLICY_DECISION",
                result_status="BLOCKED_BY_GATEWAY",
                incident_status="CONTAINED",
                latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "message": "Execution denied by security policy.",
                    "reason": evaluation.reason,
                    "decision": evaluation.decision.value,
                    "event_id": event.event_id,
                },
            )

        approval_record: ApprovalRequestRecord | None = None
        approval_verified = False

        if evaluation.decision == DecisionEnum.REQUIRE_APPROVAL:
            if not approval_id:
                event = self._emit_security_event(
                    db=db,
                    event_type="EXECUTION_BLOCKED_APPROVAL_REQUIRED",
                    identity=identity,
                    action=action,
                    evaluation=evaluation,
                    correlation_stage="POLICY_DECISION",
                    result_status="BLOCKED_NO_APPROVAL",
                    incident_status="PENDING_APPROVAL",
                    latency_ms=round((time.perf_counter() - t_start) * 1000.0, 3),
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={
                        "message": "Valid approval_id is required to execute this action.",
                        "reason": evaluation.reason,
                        "decision": evaluation.decision.value,
                        "event_id": event.event_id,
                    },
                )

            approval_record = self._verify_and_consume_approval(
                db=db,
                approval_id=approval_id,
                identity=identity,
                action=action,
                evaluation=evaluation,
            )
            approval_verified = True

        execution_result = self.broker.execute(
            action=action,
            identity=identity,
            evaluation=evaluation,
            approval_verified=approval_verified,
        )

        latency_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
        event = self._emit_security_event(
            db=db,
            event_type="ACTION_EXECUTED" if execution_result.executed else "ACTION_EXECUTION_FAILED",
            identity=identity,
            action=action,
            evaluation=evaluation,
            approval_id=approval_record.approval_id if approval_record else None,
            correlation_stage="EXECUTION_RESULT",
            result_status=execution_result.status,
            incident_status="RESOLVED" if execution_result.executed else "OPEN",
            latency_ms=latency_ms,
            extra_metadata={"execution_status": execution_result.status},
        )

        return GatewayDecisionResponse(
            request_id=action.request_id,
            task_id=action.task_id,
            principal=identity.principal,
            role=identity.role,
            decision=evaluation.decision,
            effective_decision=evaluation.decision.value,
            reason=evaluation.reason,
            policy_evaluation=evaluation,
            approval=self._to_approval_response(approval_record) if approval_record else None,
            execution=execution_result,
            security_event=event,
        )

    def decide_approval(
        self,
        db: Session,
        reviewer: AuthenticatedPrincipal,
        approval_id: str,
        payload: ApprovalDecisionInput,
    ) -> ApprovalRequestResponse:
        """Atomically approve or reject a pending approval request (REVIEWER or ADMIN in same tenant)."""
        if reviewer.role not in (RoleEnum.REVIEWER, RoleEnum.ADMIN):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only REVIEWER or ADMIN roles can approve or reject actions.",
            )

        record = db.query(ApprovalRequestRecord).filter_by(approval_id=approval_id).first()
        if record is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval request not found.")

        if record.tenant_id and record.tenant_id != reviewer.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-tenant approval decisions are prohibited.",
            )

        now = utc_now()
        if record.expires_at <= now and record.status == ApprovalStatusEnum.PENDING.value:
            db.query(ApprovalRequestRecord).filter(
                ApprovalRequestRecord.approval_id == approval_id,
                ApprovalRequestRecord.status == ApprovalStatusEnum.PENDING.value,
            ).update({"status": ApprovalStatusEnum.EXPIRED.value}, synchronize_session=False)
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Approval request has expired and cannot be decided.",
            )

        if record.status != ApprovalStatusEnum.PENDING.value:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Approval request is already '{record.status}' and cannot be modified.",
            )

        # Atomic conditional update to prevent concurrent approval TOCTOU races
        updated_rows = (
            db.query(ApprovalRequestRecord)
            .filter(
                ApprovalRequestRecord.approval_id == approval_id,
                ApprovalRequestRecord.status == ApprovalStatusEnum.PENDING.value,
            )
            .update(
                {
                    "status": payload.decision,
                    "decided_by": reviewer.principal,
                    "decision_comment": payload.comment,
                    "decided_at": now,
                },
                synchronize_session=False,
            )
        )
        db.commit()
        if updated_rows != 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Approval request was already decided concurrently.",
            )
        db.refresh(record)
        return self._to_approval_response(record)

    def _create_approval_request(
        self,
        db: Session,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
        reason: str,
    ) -> ApprovalRequestResponse:
        settings = get_settings()
        digest = compute_action_digest(
            principal=identity.principal,
            task_id=action.task_id,
            tool=action.tool.value,
            operation=action.operation,
            resource=action.resource,
            arguments=action.arguments,
        )
        now = utc_now()
        session_id = str(action.provenance.get("session_id") or identity.session_id)
        incident_id = str(action.provenance.get("incident_id") or f"inc_{action.request_id[:12]}")
        to_val = action.arguments.get("to")
        recipients = [to_val] if isinstance(to_val, str) else list(to_val or [])
        attachments = list(action.arguments.get("attachments") or [])
        query_scope = str(action.arguments.get("sql") or action.arguments.get("view") or "") or None

        record = ApprovalRequestRecord(
            approval_id=f"apr_{uuid.uuid4().hex[:16]}",
            request_id=action.request_id,
            task_id=action.task_id,
            session_id=session_id,
            incident_id=incident_id,
            tenant_id=identity.tenant_id,
            principal=identity.principal,
            agent_id=action.agent_id,
            tool=action.tool.value,
            operation=action.operation,
            resource=action.resource,
            recipients_json=json.dumps([str(r) for r in recipients]),
            attachments_json=json.dumps([str(a) for a in attachments]),
            query_scope=query_scope,
            action_details_json=json.dumps(redact_sensitive_data(action.model_dump(mode="json"))),
            action_digest=digest,
            consequence=f"Execute {action.tool.value}.{action.operation} on '{action.resource}'.",
            approver_context="Authorized SecOps Reviewer",
            reason=reason,
            status=ApprovalStatusEnum.PENDING.value,
            created_at=now,
            expires_at=now + timedelta(minutes=settings.approval_ttl_minutes),
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return self._to_approval_response(record)

    def _verify_and_consume_approval(
        self,
        db: Session,
        *,
        approval_id: str,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
        evaluation: PolicyEvaluationResult,
    ) -> ApprovalRequestRecord:
        record = db.query(ApprovalRequestRecord).filter_by(approval_id=approval_id).first()
        if record is None:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_INVALID",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
                correlation_stage="APPROVAL_DECISION",
                result_status="INVALID_APPROVAL",
                incident_status="CONTAINED",
                extra_metadata={"error": "Approval ID not found"},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid approval_id.")

        now = utc_now()
        if record.used_at is not None:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_REPLAY_REJECTED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
                correlation_stage="APPROVAL_DECISION",
                result_status="REPLAY_REJECTED",
                incident_status="CONTAINED",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Approval replay rejected: approval has already been consumed.",
            )

        if record.expires_at <= now:
            if record.status in (ApprovalStatusEnum.PENDING.value, ApprovalStatusEnum.APPROVED.value):
                record.status = ApprovalStatusEnum.EXPIRED.value
                db.commit()
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_EXPIRED_REJECTED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
                correlation_stage="APPROVAL_DECISION",
                result_status="EXPIRED_REJECTED",
                incident_status="CONTAINED",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Approval has expired and cannot be used.",
            )

        if record.status != ApprovalStatusEnum.APPROVED.value:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_NOT_APPROVED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
                correlation_stage="APPROVAL_DECISION",
                result_status="APPROVAL_NOT_APPROVED",
                incident_status="CONTAINED",
                extra_metadata={"approval_status": record.status},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Approval status is '{record.status}'; must be APPROVED.",
            )

        if record.principal != identity.principal:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_PRINCIPAL_MISMATCH",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
                correlation_stage="APPROVAL_DECISION",
                result_status="PRINCIPAL_MISMATCH",
                incident_status="CONTAINED",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Approval principal does not match authenticated caller.",
            )

        expected_digest = compute_action_digest(
            principal=identity.principal,
            task_id=action.task_id,
            tool=action.tool.value,
            operation=action.operation,
            resource=action.resource,
            arguments=action.arguments,
        )
        if record.action_digest != expected_digest:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_TAMPERED_REJECTED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
                correlation_stage="APPROVAL_DECISION",
                result_status="TAMPER_REJECTED",
                incident_status="CONTAINED",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Altered action rejected: action parameters do not match the approved action digest.",
            )

        # Atomically mark one-time approval as consumed before side effect (race-safe)
        updated_rows = (
            db.query(ApprovalRequestRecord)
            .filter(
                ApprovalRequestRecord.approval_id == approval_id,
                ApprovalRequestRecord.used_at.is_(None),
                ApprovalRequestRecord.status == ApprovalStatusEnum.APPROVED.value,
            )
            .update({"used_at": now}, synchronize_session=False)
        )
        db.commit()
        if updated_rows != 1:
            self._emit_security_event(
                db=db,
                event_type="APPROVAL_REPLAY_REJECTED",
                identity=identity,
                action=action,
                evaluation=evaluation,
                approval_id=approval_id,
                correlation_stage="APPROVAL_DECISION",
                result_status="REPLAY_REJECTED",
                incident_status="CONTAINED",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Approval replay rejected: approval has already been consumed.",
            )
        db.refresh(record)
        return record

    def _emit_security_event(
        self,
        *,
        db: Session,
        event_type: str,
        identity: AuthenticatedPrincipal,
        action: CanonicalActionRequest,
        evaluation: PolicyEvaluationResult,
        approval_id: str | None = None,
        correlation_stage: str = "POLICY_DECISION",
        result_status: str = "RECORDED",
        incident_status: str = "OPEN",
        latency_ms: float = 0.0,
        atee_data: dict[str, Any] | None = None,
        dtde_data: dict[str, Any] | None = None,
        extra_metadata: dict[str, Any] | None = None,
    ) -> SecurityEvent:
        settings = get_settings()
        severity_map = {
            DecisionEnum.ALLOW: "INFO",
            DecisionEnum.REQUIRE_APPROVAL: "MEDIUM",
            DecisionEnum.DENY: "HIGH" if evaluation.risk_level != "CRITICAL" else "CRITICAL",
        }
        event_id = f"evt_{uuid.uuid4().hex[:16]}"
        now = utc_now()
        dims_serialized = {k: v.model_dump(mode="json") for k, v in evaluation.dimensions.items()}
        session_id = str(action.provenance.get("session_id") or identity.session_id)
        incident_id = str(
            (atee_data or {}).get("incident_id")
            or action.provenance.get("incident_id")
            or f"inc_{session_id}"
        )
        source_ids = [str(s) for s in (action.provenance.get("source_ids") or [])]
        redacted_args = redact_sensitive_data(action.arguments)
        redacted_prov = redact_sensitive_data(action.provenance)
        safe_dtde = redact_sensitive_data(
            {
                "decoy_delivered": bool((dtde_data or {}).get("decoy_delivered", False)),
                "decoy_type": (dtde_data or {}).get("decoy_type"),
                "decoy_id": (dtde_data or {}).get("decoy_id"),
            }
        )
        safe_atee = redact_sensitive_data(
            {
                "strikes": int((atee_data or {}).get("strikes", 0)),
                "escalated": bool((atee_data or {}).get("escalated", False)),
                "suspended": bool((atee_data or {}).get("suspended", False)),
                "reason": (atee_data or {}).get("reason"),
                "recovery_status": (atee_data or {}).get("recovery_status"),
            }
        )
        metadata = redact_sensitive_data(
            {
                "role": identity.role.value,
                "tenant_id": identity.tenant_id,
                "matched_rule_ids": evaluation.matched_rule_ids,
                "extension_hooks": evaluation.extension_hooks,
                "atee": safe_atee,
                "dtde": safe_dtde,
                **(extra_metadata or {}),
            }
        )
        safe_next_step = (
            "Execution completed in controlled sandbox."
            if evaluation.decision == DecisionEnum.ALLOW
            else (
                "Review action details and approve/reject in Approval Inbox."
                if evaluation.decision == DecisionEnum.REQUIRE_APPROVAL
                else "Action blocked by security gateway; review incident timeline."
            )
        )

        record = SecurityEventRecord(
            event_id=event_id,
            event_type=event_type,
            severity=severity_map[evaluation.decision],
            decision=evaluation.decision.value,
            request_id=action.request_id,
            task_id=action.task_id,
            session_id=session_id,
            incident_id=incident_id,
            tenant_id=identity.tenant_id,
            correlation_stage=correlation_stage,
            approval_id=approval_id,
            principal=identity.principal,
            agent_id=action.agent_id,
            connector_id=f"gateway-{action.tool.value}",
            tool=action.tool.value,
            operation=action.operation,
            resource=action.resource,
            arguments_redacted_json=json.dumps(redacted_args),
            data_labels_json=json.dumps(list(action.data_labels)),
            source_ids_json=json.dumps(source_ids),
            provenance_json=json.dumps(redacted_prov) if redacted_prov else None,
            policy_version=settings.policy_version,
            reason=str(redact_sensitive_data(evaluation.reason)),
            safe_next_step=safe_next_step,
            approval_metadata_json=json.dumps(redact_sensitive_data(extra_metadata)) if extra_metadata else None,
            result_status=result_status,
            latency_ms=latency_ms,
            incident_status=incident_status,
            atee_json=json.dumps(safe_atee),
            dtde_json=json.dumps(safe_dtde),
            redaction_applied=True,
            dimensions_json=json.dumps(dims_serialized),
            metadata_json=json.dumps(metadata),
            created_at=now,
        )
        db.add(record)
        db.commit()

        event = SecurityEvent(
            event_id=event_id,
            event_type=event_type,
            severity=severity_map[evaluation.decision],
            decision=evaluation.decision,
            request_id=action.request_id,
            task_id=action.task_id,
            session_id=session_id,
            approval_id=approval_id,
            principal=identity.principal,
            agent_id=action.agent_id,
            tool=action.tool.value,
            operation=action.operation,
            resource=action.resource,
            reason=record.reason,
            dimensions=dims_serialized,
            metadata=metadata,
            timestamp=now,
        )

        logger.info(
            "Security event emitted",
            extra={"structured_data": event.model_dump(mode="json")},
        )
        for listener in self._listeners:
            listener(event)
        return event

    @staticmethod
    def _event_type_for_decision(decision: DecisionEnum, *, prefix: str) -> str:
        return f"{prefix}_{decision.value}"

    @staticmethod
    def _to_approval_response(record: ApprovalRequestRecord) -> ApprovalRequestResponse:
        return ApprovalRequestResponse(
            approval_id=record.approval_id,
            request_id=record.request_id,
            task_id=record.task_id,
            session_id=record.session_id,
            incident_id=record.incident_id,
            tenant_id=record.tenant_id,
            principal=record.principal,
            agent_id=record.agent_id,
            tool=record.tool,
            operation=record.operation,
            resource=record.resource,
            action_details=json.loads(record.action_details_json),
            action_digest=record.action_digest,
            consequence=record.consequence,
            approver_context=record.approver_context,
            reason=record.reason,
            status=ApprovalStatusEnum(record.status),
            created_at=record.created_at,
            expires_at=record.expires_at,
            decided_by=record.decided_by,
            decided_at=record.decided_at,
            used_at=record.used_at,
        )
