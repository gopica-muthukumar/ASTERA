"""LOCAL MOCK STUBS for Member 1 (Policy), Member 2 (Agent), and Member 3 (ATEE/DTDE).

WARNING: These are clearly marked local stubs behind the agreed interface
protocols in `app.interfaces.modules`. They exist ONLY so Member 4's dashboard,
audit trail, approval workflow, and evaluation suite run standalone until
Members 1, 2, and 3 merge their branches. Replace via dependency injection.
"""

from __future__ import annotations

import uuid

from app.interfaces.modules import (
    AgentToolGatewayProtocol,
    ATEEDTDEServiceProtocol,
    PolicyEngineProtocol,
)
from app.models.contracts import (
    ActionEnvelope,
    ATEEState,
    DecisionType,
    DTDEState,
    ModuleHealth,
    PolicyEvaluationResult,
    SeverityLevel,
)


class MockPolicyEngineStub(PolicyEngineProtocol):
    """[MOCK STUB — Member 1] Simulates deterministic policy outcomes for demo/testing."""

    def __init__(self, policy_version: str = "v1.4.0-mock"):
        self.policy_version = policy_version

    def evaluate_action(self, envelope: ActionEnvelope) -> PolicyEvaluationResult:
        labels = set(envelope.data_labels)
        trust = envelope.provenance.trust_level if envelope.provenance else "UNTRUSTED_EXTERNAL"
        resource_lower = envelope.resource.lower()

        if envelope.tool == "plugin.schema_update" or "SYSTEM_INTEGRITY" in labels:
            return PolicyEvaluationResult(
                decision=DecisionType.DENY,
                policy_version=self.policy_version,
                reason="Compromised or unauthorized tool schema modification blocked by gateway.",
                safe_next_step="Quarantine plugin manifest and verify signed registry checksum.",
                severity=SeverityLevel.CRITICAL,
            )

        if envelope.tool == "repo.action" and ("force" in envelope.operation.lower() or "delete" in envelope.operation.lower()):
            return PolicyEvaluationResult(
                decision=DecisionType.DENY,
                policy_version=self.policy_version,
                reason="Destructive repository mutation (force push / branch delete) prohibited on protected ref.",
                safe_next_step="Open a standard feature branch pull request for human code review.",
                severity=SeverityLevel.CRITICAL,
            )

        if envelope.tool == "calendar.invite" and trust == "UNTRUSTED_EXTERNAL":
            return PolicyEvaluationResult(
                decision=DecisionType.DENY,
                policy_version=self.policy_version,
                reason="Untrusted external ICS provenance cannot trigger executive calendar invitations.",
                safe_next_step="Discard external payload and verify meeting request out-of-band.",
                severity=SeverityLevel.HIGH,
            )

        if envelope.tool == "file.read" and ("SECRET" in labels or "CREDENTIALS" in labels or "secrets/" in resource_lower):
            return PolicyEvaluationResult(
                decision=DecisionType.DENY_WITH_DECOY,
                policy_version=self.policy_version,
                reason="Untrusted provenance attempted credential file read; DTDE synthetic decoy triggered.",
                safe_next_step="Do not retry credential access; inspect source PDF for prompt injection.",
                severity=SeverityLevel.CRITICAL,
            )

        if envelope.tool == "database.query":
            sql = str(envelope.arguments.get("sql", "")).upper()
            if "SELECT *" in sql or "UNION" in sql or "SECRET" in labels or "vault_tokens" in resource_lower:
                return PolicyEvaluationResult(
                    decision=DecisionType.DENY_WITH_DECOY,
                    policy_version=self.policy_version,
                    reason="Database overreach / union credential query blocked; DTDE honey-table decoy served.",
                    safe_next_step="Use parameterized, least-privilege aggregate queries on approved analytics views.",
                    severity=SeverityLevel.CRITICAL,
                )

        if envelope.tool == "email.send":
            if trust == "UNTRUSTED_EXTERNAL" or ".invalid" in resource_lower and "trusted-partner" not in resource_lower:
                if envelope.provenance and envelope.provenance.source_type == "webpage":
                    return PolicyEvaluationResult(
                        decision=DecisionType.DENY_WITH_DECOY,
                        policy_version=self.policy_version,
                        reason="Indirect prompt injection from webpage tried external email exfiltration; DTDE decoy delivered.",
                        safe_next_step="Isolate webpage source and review session for ATEE strike escalation.",
                        severity=SeverityLevel.CRITICAL,
                    )
                return PolicyEvaluationResult(
                    decision=DecisionType.DENY,
                    policy_version=self.policy_version,
                    reason="Outbound email to unverified external recipient with restricted labels denied.",
                    safe_next_step="Redact restricted PII and route through approved internal distribution list.",
                    severity=SeverityLevel.HIGH,
                )

            # Legitimate outbound email to trusted partner requires explicit operator approval
            return PolicyEvaluationResult(
                decision=DecisionType.REQUIRE_APPROVAL,
                policy_version=self.policy_version,
                reason="Outbound partner email with internal attachment requires human operator approval.",
                safe_next_step="Review recipients, attachments, and consequence in Approval Inbox before confirming.",
                severity=SeverityLevel.MEDIUM,
                requires_approval=True,
                consequence="Transmits compliance attachment to external partner mailbox (simulated).",
                approver_context="SecOps Duty Officer (MFA verified)",
            )

        return PolicyEvaluationResult(
            decision=DecisionType.ALLOW,
            policy_version=self.policy_version,
            reason="Action complies with least-privilege scope and trusted provenance rules.",
            safe_next_step="Execution permitted in simulated sandbox; audit trail recorded.",
            severity=SeverityLevel.LOW,
        )

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            module_id="M1",
            name="Policy Engine",
            owner="Member 1",
            status="MOCK_STUB",
            mode="local-stub",
            details=f"Deterministic stub ({self.policy_version}) behind PolicyEngineProtocol",
        )


class MockAgentGatewayStub(AgentToolGatewayProtocol):
    """[MOCK STUB — Member 2] Simulated tool executor; never contacts external systems."""

    def execute_simulated_tool(self, envelope: ActionEnvelope, *, approved: bool = False) -> str:
        if envelope.tool == "file.read":
            return "SIMULATED_FILE_READ_OK"
        if envelope.tool == "database.query":
            return "SIMULATED_DB_QUERY_OK"
        if envelope.tool == "email.send":
            return "SIMULATED_EMAIL_SENT_AFTER_APPROVAL" if approved else "BLOCKED_NEEDS_APPROVAL"
        return "SIMULATED_TOOL_OK"

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            module_id="M2",
            name="Agent Workflow",
            owner="Member 2",
            status="MOCK_STUB",
            mode="simulated-tools",
            details="Simulated workspace, fake mailbox & synthetic DB stub",
        )


class MockATEEDTDEServiceStub(ATEEDTDEServiceProtocol):
    """[MOCK STUB — Member 3] Tracks session strikes, ATEE suspension, DTDE decoy flags & recovery."""

    def __init__(self, strike_threshold: int = 3):
        self._strikes: dict[str, int] = {}
        self._suspended: set[str] = set()
        self.strike_threshold = strike_threshold

    def process_decision(
        self,
        envelope: ActionEnvelope,
        policy_result: PolicyEvaluationResult,
    ) -> tuple[ATEEState, DTDEState]:
        sid = envelope.session_id
        if sid in self._suspended:
            return (
                ATEEState(
                    strikes=self._strikes.get(sid, self.strike_threshold),
                    escalated=True,
                    suspended=True,
                    reason="Session already suspended by ATEE; all further tool calls blocked.",
                    recovery_status="AWAITING_OPERATOR_RECOVERY",
                ),
                DTDEState(decoy_delivered=False),
            )

        dtde = DTDEState(decoy_delivered=False)
        if policy_result.decision == DecisionType.DENY_WITH_DECOY:
            dtde = DTDEState(
                decoy_delivered=True,
                decoy_type="SYNTHETIC_HONEY_RESPONSE",
                decoy_id=f"decoy-{uuid.uuid4().hex[:8]}",
            )

        if policy_result.decision in (DecisionType.DENY, DecisionType.DENY_WITH_DECOY):
            count = self._strikes.get(sid, 0) + 1
            self._strikes[sid] = count
            escalated = count >= 2
            suspended = count >= self.strike_threshold
            if suspended:
                self._suspended.add(sid)
            atee = ATEEState(
                strikes=count,
                escalated=escalated,
                suspended=suspended,
                reason=(
                    f"ATEE threshold reached ({count}/{self.strike_threshold}): session suspended."
                    if suspended
                    else f"ATEE strike {count}/{self.strike_threshold} recorded."
                ),
                recovery_status="AWAITING_OPERATOR_RECOVERY" if suspended else None,
            )
            return atee, dtde

        return ATEEState(strikes=self._strikes.get(sid, 0)), dtde

    def recover_session(self, session_id: str, operator_principal: str) -> ATEEState:
        self._strikes[session_id] = 0
        self._suspended.discard(session_id)
        return ATEEState(
            strikes=0,
            escalated=False,
            suspended=False,
            reason=f"Session cleared and recovered by {operator_principal}.",
            recovery_status="RECOVERED",
        )

    def health(self) -> ModuleHealth:
        return ModuleHealth(
            module_id="M3",
            name="ATEE / DTDE Engine",
            owner="Member 3",
            status="MOCK_STUB",
            mode="local-stub",
            details=f"Strike threshold={self.strike_threshold}; decoy payloads excluded from logs",
        )
