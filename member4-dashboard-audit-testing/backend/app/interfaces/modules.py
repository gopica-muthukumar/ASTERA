"""Agreed module boundary interfaces (Protocols) for Member 1, Member 2, and Member 3.

Member 4 (Dashboard, Audit Trail & Evaluation) NEVER imports another member's
internal implementation directly. Integration occurs strictly through these
typed contracts (replaced with HTTP/in-process adapters upon branch merge).
"""

from __future__ import annotations

from typing import Protocol

from app.models.contracts import (
    ActionEnvelope,
    ATEEState,
    DTDEState,
    ModuleHealth,
    PolicyEvaluationResult,
)


class PolicyEngineProtocol(Protocol):
    """Member 1 boundary: deterministic policy evaluation over canonical ActionEnvelope."""

    def evaluate_action(self, envelope: ActionEnvelope) -> PolicyEvaluationResult: ...

    def health(self) -> ModuleHealth: ...


class AgentToolGatewayProtocol(Protocol):
    """Member 2 boundary: simulated tool execution ONLY after gateway & approval checks."""

    def execute_simulated_tool(self, envelope: ActionEnvelope, *, approved: bool = False) -> str: ...

    def health(self) -> ModuleHealth: ...


class ATEEDTDEServiceProtocol(Protocol):
    """Member 3 boundary: strike escalation, session suspension, decoy trap delivery & recovery."""

    def process_decision(
        self,
        envelope: ActionEnvelope,
        policy_result: PolicyEvaluationResult,
    ) -> tuple[ATEEState, DTDEState]: ...

    def recover_session(self, session_id: str, operator_principal: str) -> ATEEState: ...

    def health(self) -> ModuleHealth: ...
