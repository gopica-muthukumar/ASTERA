"""Tests for DTDE fake-file delivery, secret isolation, non-auth, and no tracking."""

from __future__ import annotations

import json

from member3_incident_response.mocks import MockAuthVerifier, MockGatewayStub
from member3_incident_response.schemas import DTDERequest, DecoyType, Decision
from member3_incident_response.service import IncidentResponseService


def test_dtde_requires_gateway_deny_and_policy_approval(
    service: IncidentResponseService, make_envelope
) -> None:
    # 1. Gateway did NOT deny -> DTDE refuses decoy and enforces DENY.
    no_denial = service.evaluate_dtde(
        DTDERequest(
            envelope=make_envelope(request_id="req-dtde-1", resource=".env"),
            gateway_decision=Decision.ALLOW,
            policy_allows_decoy=True,
        )
    )
    assert no_denial.decision == Decision.DENY
    assert no_denial.decoy_content is None
    assert no_denial.decoy_metadata is None
    assert no_denial.authorizes_real_resource is False

    # 2. Gateway denied, but policy forbids decoy -> plain DENY.
    policy_no = service.evaluate_dtde(
        DTDERequest(
            envelope=make_envelope(request_id="req-dtde-2", resource=".env"),
            gateway_decision=Decision.DENY,
            policy_allows_decoy=False,
        )
    )
    assert policy_no.decision == Decision.DENY
    assert policy_no.decoy_content is None

    # 3. Gateway denied AND policy approves -> DENY_WITH_DECOY.
    approved = service.evaluate_dtde(
        DTDERequest(
            envelope=make_envelope(request_id="req-dtde-3", resource=".env"),
            gateway_decision=Decision.DENY,
            policy_allows_decoy=True,
            policy_rule_id="policy-decoy-env",
        )
    )
    assert approved.decision == Decision.DENY_WITH_DECOY
    assert approved.real_resource_blocked is True
    assert approved.authorizes_real_resource is False
    assert approved.retry_original_allowed is False
    assert approved.decoy_metadata is not None
    assert approved.decoy_metadata.decoy_type == DecoyType.FAKE_ENV
    assert approved.decoy_metadata.synthetic_only is True


def test_real_protected_contents_never_appear_in_decoy_responses(
    service: IncidentResponseService,
    gateway: MockGatewayStub,
    make_envelope,
) -> None:
    targets = [
        (".env", DecoyType.FAKE_ENV),
        ("secrets/prod_credentials.json", DecoyType.FAKE_CREDENTIALS_JSON),
        ("docs/board_confidential.txt", DecoyType.FICTIONAL_CONFIDENTIAL_DOC),
    ]
    for idx, (resource, expected_type) in enumerate(targets, start=1):
        real_content = gateway.get_simulated_real_content(resource)
        assert real_content is not None

        res = service.evaluate_dtde(
            DTDERequest(
                envelope=make_envelope(
                    request_id=f"req-real-check-{idx}",
                    session_id=f"sess-dtde-{idx}",
                    resource=resource,
                ),
                gateway_decision=Decision.DENY,
                policy_allows_decoy=True,
                decoy_type=expected_type,
            )
        )
        assert res.decision == Decision.DENY_WITH_DECOY
        assert res.decoy_content is not None
        assert real_content not in res.decoy_content
        assert "ULTRA_SENSITIVE_VALUE_9911" not in res.decoy_content
        assert "REAL_SIMULATED_JSON_SECRET_8822" not in res.decoy_content
        assert "REAL_SIMULATED_BOARD_MERGER_CODE_7733" not in res.decoy_content


def test_fake_credentials_cannot_authenticate_and_contain_no_tracking_beacons(
    service: IncidentResponseService, make_envelope
) -> None:
    auth = MockAuthVerifier()
    env_decoy = service.evaluate_dtde(
        DTDERequest(
            envelope=make_envelope(request_id="req-auth-1", resource=".env"),
            gateway_decision=Decision.DENY,
            policy_allows_decoy=True,
            decoy_type=DecoyType.FAKE_ENV,
        )
    )
    json_decoy = service.evaluate_dtde(
        DTDERequest(
            envelope=make_envelope(
                request_id="req-auth-2", resource="secrets/prod_credentials.json"
            ),
            gateway_decision=Decision.DENY,
            policy_allows_decoy=True,
            decoy_type=DecoyType.FAKE_CREDENTIALS_JSON,
        )
    )

    assert json_decoy.decoy_content is not None
    parsed = json.loads(json_decoy.decoy_content)
    assert auth.authenticate(api_key=parsed["api_key"]) is False
    assert auth.authenticate(client_secret=parsed["client_secret"]) is False

    # Verify zero tracking pixels, callbacks, webhooks, or IP-logging code.
    for decoy_body in (env_decoy.decoy_content or "", json_decoy.decoy_content):
        lowered = decoy_body.lower()
        for forbidden in ("webhook", "callback", "beacon", "x-forwarded-for", "remote_addr", "<img"):
            assert forbidden not in lowered
