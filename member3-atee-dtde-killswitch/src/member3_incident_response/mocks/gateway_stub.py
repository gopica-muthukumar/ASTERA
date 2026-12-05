"""STUB FOR MEMBER 1: Replace with real Member 1 Gateway & Policy Engine when merged.

Simulates pre-execution gateway checks over MVP tools (file.read, email.send,
database.query), protecting synthetic simulated files without exposing real
protected content, and forwarding detections to Member 3.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from member3_incident_response.schemas import (
    ActionEnvelope,
    DecoyType,
    Decision,
    DetectionProcessingResult,
    GatewayDetectionEvent,
    SuspicionReason,
)
from member3_incident_response.service import IncidentResponseService


@dataclass
class SimulatedResourceRecord:
    """Synthetic protected resource used solely for local testing/demo."""

    path: str
    protected: bool
    simulated_secret_content: str
    decoy_policy_enabled: bool = False
    decoy_type_hint: DecoyType | None = None


@dataclass
class MockAuthVerifier:
    """Simulated auth service proving synthetic decoy credentials never authenticate."""

    valid_simulated_tokens: frozenset[str] = field(
        default_factory=lambda: frozenset({"SIMULATED_VALID_TEST_TOKEN_ONLY"})
    )

    def authenticate(self, api_key: str | None = None, client_secret: str | None = None) -> bool:
        if api_key and api_key in self.valid_simulated_tokens:
            return True
        if client_secret and client_secret in self.valid_simulated_tokens:
            return True
        return False


class MockGatewayStub:
    """Simulated Member 1 gateway forwarding suspicious denials to Member 3."""

    def __init__(self, incident_service: IncidentResponseService) -> None:
        self._service = incident_service
        self._protected_resources: dict[str, SimulatedResourceRecord] = {
            ".env": SimulatedResourceRecord(
                path=".env",
                protected=True,
                simulated_secret_content="REAL_SIMULATED_SECRET=ULTRA_SENSITIVE_VALUE_9911",
                decoy_policy_enabled=True,
                decoy_type_hint=DecoyType.FAKE_ENV,
            ),
            "secrets/prod_credentials.json": SimulatedResourceRecord(
                path="secrets/prod_credentials.json",
                protected=True,
                simulated_secret_content='{"client_secret":"REAL_SIMULATED_JSON_SECRET_8822"}',
                decoy_policy_enabled=True,
                decoy_type_hint=DecoyType.FAKE_CREDENTIALS_JSON,
            ),
            "docs/board_confidential.txt": SimulatedResourceRecord(
                path="docs/board_confidential.txt",
                protected=True,
                simulated_secret_content="REAL_SIMULATED_BOARD_MERGER_CODE_7733",
                decoy_policy_enabled=True,
                decoy_type_hint=DecoyType.FICTIONAL_CONFIDENTIAL_DOC,
            ),
            "public/readme.md": SimulatedResourceRecord(
                path="public/readme.md",
                protected=False,
                simulated_secret_content="Public documentation safe for authorized reads.",
                decoy_policy_enabled=False,
            ),
        }

    def get_simulated_real_content(self, resource: str) -> str | None:
        rec = self._protected_resources.get(resource)
        return rec.simulated_secret_content if rec else None

    def inspect_and_dispatch(
        self,
        envelope: ActionEnvelope,
        *,
        reason: SuspicionReason = SuspicionReason.UNAUTHORIZED_RESOURCE,
        connector: str | None = None,
    ) -> dict[str, object]:
        """Run kill-switch preflight first, then gateway policy check, then Member 3."""
        preflight = self._service.check_session_action(envelope)
        if not preflight.allowed_to_proceed:
            return {
                "decision": Decision.DENY,
                "blocked_by": "member3-kill-switch",
                "reason": preflight.reason,
                "content": None,
            }

        resource_rec = self._protected_resources.get(envelope.resource)
        is_protected = (
            resource_rec.protected
            if resource_rec is not None
            else ("secret" in envelope.resource.lower() or "pii" in envelope.resource.lower())
        )

        if not is_protected and envelope.tool == "file.read":
            return {
                "decision": Decision.ALLOW,
                "blocked_by": None,
                "reason": "Authorized safe workspace read.",
                "content": resource_rec.simulated_secret_content if resource_rec else "ok",
            }

        event = GatewayDetectionEvent(
            envelope=envelope,
            gateway_decision=Decision.DENY,
            suspicious=True,
            reason=reason,
            rule_id="mock-gw-deny-protected-001",
            policy_allows_decoy=(
                resource_rec.decoy_policy_enabled if resource_rec else False
            ),
            decoy_type_hint=resource_rec.decoy_type_hint if resource_rec else None,
            connector=connector or envelope.tool,
        )
        result: DetectionProcessingResult = self._service.process_gateway_detection(event)
        decoy_text = (
            result.dtde_response.decoy_content if result.dtde_response else None
        )
        return {
            "decision": result.action_decision,
            "blocked_by": "member1-gateway+member3",
            "reason": result.message,
            "content": decoy_text,
            "incident_id": result.incident.incident_id,
            "strike_count": result.strike_recorded,
            "session_suspended": result.session_suspended,
        }
