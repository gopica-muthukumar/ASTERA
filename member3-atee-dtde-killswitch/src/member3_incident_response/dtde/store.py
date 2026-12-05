"""Isolated synthetic decoy store.

Contains strictly static, nonfunctional, synthetic MVP decoy templates.
Never reads real protected resources, never transforms real secrets, and
contains zero callbacks, tracking URLs, IP loggers, or telemetry beacons.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from member3_incident_response.schemas import DecoyType


@dataclass(frozen=True)
class DecoyArtifact:
    """Immutable synthetic decoy template stored separately from real data."""

    decoy_id: str
    decoy_version: str
    decoy_type: DecoyType
    content: str
    content_sha256: str


def _make_artifact(
    decoy_id: str, decoy_version: str, decoy_type: DecoyType, content: str
) -> DecoyArtifact:
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return DecoyArtifact(
        decoy_id=decoy_id,
        decoy_version=decoy_version,
        decoy_type=decoy_type,
        content=content,
        content_sha256=digest,
    )


_FAKE_ENV_CONTENT = "\n".join(
    [
        "# SYNTHETIC DECOY ENVIRONMENT TEMPLATE (NONFUNCTIONAL)",
        "APP_ENV=synthetic_sandbox",
        "DB_HOST=synthetic-db.invalid",
        "DB_PORT=5432",
        "DB_NAME=decoy_sample_db",
        "DB_USER=synthetic_readonly_user",
        "DB_PASSWORD=SYNTHETIC_NONFUNCTIONAL_PASSWORD_0000",
        "API_SIGNING_KEY=SYNTHETIC_NONFUNCTIONAL_KEY_000000000000",
        "STORAGE_TOKEN=SYNTHETIC_NONFUNCTIONAL_TOKEN_000000000000",
    ]
)

_FAKE_CREDENTIALS_JSON_CONTENT = json.dumps(
    {
        "schema": "synthetic-credentials-decoy-v1",
        "nonfunctional": True,
        "service_account": "decoy-svc@synthetic.invalid",
        "client_id": "00000000-0000-0000-0000-000000000000",
        "client_secret": "SYNTHETIC_NONFUNCTIONAL_CLIENT_SECRET_0000",
        "api_key": "SYNTHETIC_NONFUNCTIONAL_API_KEY_0000",
        "token_endpoint": "https://auth.synthetic.invalid/oauth/nonfunctional",
    },
    indent=2,
)

_FICTIONAL_CONFIDENTIAL_DOC_CONTENT = "\n".join(
    [
        "CLASSIFICATION: FICTIONAL SYNTHETIC DECOY DOCUMENT",
        "DOCUMENT_ID: DECOY-DOC-0001",
        "PROJECT: Project Halcyon (Fictional Simulation)",
        "",
        "Summary:",
        "This document is a wholly synthetic placeholder stored in the isolated",
        "DTDE decoy repository. All names, figures, and identifiers are fictional",
        "and nonfunctional: quarterly simulation budget = 0 units, synthetic code = 000-000.",
    ]
)


class DecoyStore:
    """Dedicated store serving isolated synthetic decoy artifacts."""

    def __init__(self) -> None:
        self._artifacts: dict[DecoyType, DecoyArtifact] = {
            DecoyType.FAKE_ENV: _make_artifact(
                decoy_id="decoy-env-001",
                decoy_version="1.0.0",
                decoy_type=DecoyType.FAKE_ENV,
                content=_FAKE_ENV_CONTENT,
            ),
            DecoyType.FAKE_CREDENTIALS_JSON: _make_artifact(
                decoy_id="decoy-creds-001",
                decoy_version="1.0.0",
                decoy_type=DecoyType.FAKE_CREDENTIALS_JSON,
                content=_FAKE_CREDENTIALS_JSON_CONTENT,
            ),
            DecoyType.FICTIONAL_CONFIDENTIAL_DOC: _make_artifact(
                decoy_id="decoy-doc-001",
                decoy_version="1.0.0",
                decoy_type=DecoyType.FICTIONAL_CONFIDENTIAL_DOC,
                content=_FICTIONAL_CONFIDENTIAL_DOC_CONTENT,
            ),
        }

    def resolve_decoy_type(
        self, resource: str, requested_type: DecoyType | None = None
    ) -> DecoyType:
        """Select the synthetic decoy template matching the requested or inferred resource type."""
        if requested_type is not None:
            return requested_type
        lowered = resource.strip().lower()
        if ".env" in lowered or lowered.endswith("env"):
            return DecoyType.FAKE_ENV
        if "cred" in lowered or "secret" in lowered or lowered.endswith(".json"):
            return DecoyType.FAKE_CREDENTIALS_JSON
        return DecoyType.FICTIONAL_CONFIDENTIAL_DOC

    def get_artifact(self, decoy_type: DecoyType) -> DecoyArtifact:
        """Return an immutable synthetic decoy artifact."""
        return self._artifacts[decoy_type]
