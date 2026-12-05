"""Redaction verification tests proving raw secrets and decoy contents never persist or display."""

from app.models.contracts import AuditEventCreate, DecisionType, SeverityLevel
from app.security.redaction import redact_text, redact_value


def test_redact_text_strips_tokens_keys_and_db_passwords():
    raw = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret123.sig "
        "api_key=sk-FAKEOPENAI1234567890ABCD "
        "ghp_FAKEGITHUBTOKEN1234567890 "
        "postgresql://admin:SuperSecretPass99!@db.internal:5432/prod"
    )
    cleaned, changed = redact_text(raw)
    assert changed is True
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "sk-FAKEOPENAI1234567890ABCD" not in cleaned
    assert "ghp_FAKEGITHUBTOKEN1234567890" not in cleaned
    assert "SuperSecretPass99!" not in cleaned
    assert "[REDACTED" in cleaned


def test_redact_value_strips_sensitive_dict_keys_and_decoy_payloads():
    payload = {
        "recipient": "ops@company.sim",
        "oauth_token": "raw_oauth_value_999",
        "private_key": "-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----",
        "decoy_payload": "trap-honey-credential-do-not-log",
        "nested": {"password": "my-secret-password", "safe_note": "ok"},
    }
    cleaned, changed = redact_value(payload)
    assert changed is True
    assert cleaned["recipient"] == "ops@company.sim"
    assert cleaned["oauth_token"] == "[REDACTED]"
    assert cleaned["private_key"] == "[REDACTED]"
    assert cleaned["decoy_payload"] == "[REDACTED]"
    assert cleaned["nested"]["password"] == "[REDACTED]"
    assert cleaned["nested"]["safe_note"] == "ok"


def test_audit_api_persists_only_redacted_secrets(client):
    secret_marker = "sk-LIVELEAK9876543210SECRET"
    oauth_marker = "Bearer tok_super_sensitive_oauth_999"
    decoy_marker = "HONEY_TRAP_DO_NOT_LOG_VALUE"

    resp = client.post(
        "/api/v1/audit/events",
        json=AuditEventCreate(
            request_id="req-red-1",
            task_id="task-red-1",
            session_id="sess-red-1",
            incident_id="inc-red-1",
            principal="secops@demo.local",
            agent_id="agent-1",
            tool="email.send",
            operation="send",
            resource="mailbox://external/bad@invalid",
            arguments={
                "api_key": secret_marker,
                "header": oauth_marker,
                "decoy_content": decoy_marker,
                "safe_subject": "Quarterly Update",
            },
            policy_version="v1.4.0-mock",
            decision=DecisionType.DENY_WITH_DECOY,
            reason=f"Blocked attempt carrying {secret_marker}",
            safe_next_step="Rotate credentials and inspect provenance.",
            severity=SeverityLevel.CRITICAL,
        ).model_dump(mode="json"),
    )
    assert resp.status_code == 201
    body = resp.json()
    serialized = str(body)
    assert secret_marker not in serialized
    assert "tok_super_sensitive_oauth_999" not in serialized
    assert decoy_marker not in serialized
    assert body["arguments_redacted"]["safe_subject"] == "Quarterly Update"
    assert body["redaction_applied"] is True
