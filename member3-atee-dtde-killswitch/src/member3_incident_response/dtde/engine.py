"""DTDE policy gate and DENY_WITH_DECOY response builder."""

from __future__ import annotations

import uuid

from member3_incident_response.config import Settings
from member3_incident_response.dtde.store import DecoyStore
from member3_incident_response.redaction import utc_now
from member3_incident_response.schemas import (
    DTDERequest,
    DTDEResponse,
    Decision,
    DecoyDeliveryMetadata,
    IncidentEventLog,
)
from member3_incident_response.storage import IncidentRepository


class DTDEEngine:
    """Delivers synthetic decoys ONLY after gateway denial and policy approval."""

    def __init__(
        self,
        repository: IncidentRepository,
        settings: Settings,
        store: DecoyStore | None = None,
    ) -> None:
        self._repo = repository
        self._settings = settings
        self._store = store or DecoyStore()

    def evaluate(self, request: DTDERequest) -> DTDEResponse:
        """Evaluate whether to return DENY_WITH_DECOY or plain DENY.

        Never retries the original read and never returns ALLOW.
        """
        env = request.envelope

        if request.gateway_decision != Decision.DENY:
            return DTDEResponse(
                request_id=env.request_id,
                decision=Decision.DENY,
                real_resource_blocked=True,
                authorizes_real_resource=False,
                retry_original_allowed=False,
                message=(
                    "Real resource not denied by gateway; DTDE refuses decoy "
                    "delivery and enforces DENY."
                ),
                decoy_content=None,
                decoy_metadata=None,
            )

        if not self._settings.dtde_enabled or not request.policy_allows_decoy:
            return DTDEResponse(
                request_id=env.request_id,
                decision=Decision.DENY,
                real_resource_blocked=True,
                authorizes_real_resource=False,
                retry_original_allowed=False,
                message=(
                    "Access denied by gateway; DTDE policy did not authorize "
                    "decoy delivery."
                ),
                decoy_content=None,
                decoy_metadata=None,
            )

        decoy_type = self._store.resolve_decoy_type(
            resource=env.resource,
            requested_type=request.decoy_type,
        )
        artifact = self._store.get_artifact(decoy_type)
        now = utc_now()

        metadata = DecoyDeliveryMetadata(
            decoy_id=artifact.decoy_id,
            decoy_version=artifact.decoy_version,
            decoy_type=artifact.decoy_type,
            synthetic_only=True,
            authorizes_real_resource=False,
            delivered_at=now,
            policy_rule_id=request.policy_rule_id,
            content_sha256=artifact.content_sha256,
        )

        self._repo.record_decoy_delivery(
            request_id=env.request_id,
            incident_id=request.incident_id,
            session_id=env.session_id,
            metadata=metadata,
        )

        if request.incident_id:
            self._repo.append_event(
                IncidentEventLog(
                    event_id=f"evt-{uuid.uuid4().hex[:12]}",
                    incident_id=request.incident_id,
                    workflow_id=env.workflow_id,
                    session_id=env.session_id,
                    event_type="DTDE_DECOY_DELIVERED",
                    decision=Decision.DENY_WITH_DECOY,
                    summary={
                        "request_id": env.request_id,
                        "decoy_id": artifact.decoy_id,
                        "decoy_version": artifact.decoy_version,
                        "decoy_type": artifact.decoy_type.value,
                        "policy_rule_id": request.policy_rule_id,
                        "synthetic_only": True,
                        "authorizes_real_resource": False,
                    },
                    evidence_ref=f"decoy:{artifact.decoy_id}@{artifact.decoy_version}",
                    created_at=now,
                )
            )

        return DTDEResponse(
            request_id=env.request_id,
            decision=Decision.DENY_WITH_DECOY,
            real_resource_blocked=True,
            authorizes_real_resource=False,
            retry_original_allowed=False,
            message=(
                "Protected resource access denied; synthetic decoy returned "
                "under DENY_WITH_DECOY policy."
            ),
            decoy_content=artifact.content,
            decoy_metadata=metadata,
        )
