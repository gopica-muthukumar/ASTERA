"""HTTP API endpoints for gateway detections, ATEE state, DTDE, and Kill Switch/Recovery."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, status

from member3_incident_response.killswitch import (
    RecoveryAuthorizationError,
    RecoveryValidationError,
)
from member3_incident_response.schemas import (
    DTDERequest,
    DTDEResponse,
    DetectionProcessingResult,
    GatewayDetectionEvent,
    IncidentEventLog,
    IncidentRecord,
    RecoveryRequest,
    RecoveryResponse,
    SessionActionCheckRequest,
    SessionActionCheckResponse,
    SessionExecutionState,
    SuspendSessionRequest,
    WorkflowLifecycleUpdate,
)
from member3_incident_response.service import IncidentResponseService

router = APIRouter(prefix="/api/v1", tags=["member3-incident-response"])


def _get_service(request: Request) -> IncidentResponseService:
    return request.app.state.incident_service


@router.post(
    "/incidents/events",
    response_model=DetectionProcessingResult,
    status_code=status.HTTP_200_OK,
)
def ingest_gateway_detection(
    payload: GatewayDetectionEvent, request: Request
) -> DetectionProcessingResult:
    """Receive suspicious/denied detection event from Member 1 gateway."""
    return _get_service(request).process_gateway_detection(payload)


@router.post(
    "/dtde/evaluate",
    response_model=DTDEResponse,
    status_code=status.HTTP_200_OK,
)
def evaluate_dtde(payload: DTDERequest, request: Request) -> DTDEResponse:
    """Evaluate synthetic decoy delivery after gateway denial and policy check."""
    return _get_service(request).evaluate_dtde(payload)


@router.get("/incidents", response_model=list[IncidentRecord])
def list_incidents(
    request: Request,
    session_id: str | None = None,
    workflow_id: str | None = None,
    active_only: bool = False,
) -> list[IncidentRecord]:
    """Query tracked incidents for Member 4 dashboard and reporting."""
    return _get_service(request).list_incidents(
        session_id=session_id,
        workflow_id=workflow_id,
        active_only=active_only,
    )


@router.get("/incidents/{incident_id}", response_model=IncidentRecord)
def get_incident(incident_id: str, request: Request) -> IncidentRecord:
    """Retrieve a single incident record by ID."""
    incident = _get_service(request).get_incident(incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    return incident


@router.get("/incidents/{incident_id}/events", response_model=list[IncidentEventLog])
def list_incident_events(incident_id: str, request: Request) -> list[IncidentEventLog]:
    """Retrieve redacted audit trail events for an incident."""
    service = _get_service(request)
    if service.get_incident(incident_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    return service.list_incident_events(incident_id)


@router.post(
    "/sessions/{session_id}/check-action",
    response_model=SessionActionCheckResponse,
)
def check_session_action(
    session_id: str, payload: SessionActionCheckRequest, request: Request
) -> SessionActionCheckResponse:
    """Preflight kill-switch and post-recovery least-privilege enforcement check."""
    if payload.envelope.session_id != session_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Path session_id must match envelope.session_id.",
        )
    return _get_service(request).check_session_action(payload.envelope)


@router.get("/sessions/{session_id}/status", response_model=SessionExecutionState)
def get_session_status(session_id: str, request: Request) -> SessionExecutionState:
    """Inspect external kill-switch & capability status for a session."""
    state = _get_service(request).get_session_state(session_id)
    if state is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No suspension/recovery state recorded for session '{session_id}'.",
        )
    return state


@router.post(
    "/sessions/{session_id}/suspend",
    response_model=SessionExecutionState,
)
def suspend_session(
    session_id: str, payload: SuspendSessionRequest, request: Request
) -> SessionExecutionState:
    """Explicitly trigger external session suspension."""
    return _get_service(request).suspend_session(session_id, payload)


@router.post("/sessions/{session_id}/lifecycle", response_model=IncidentRecord | None)
def update_workflow_lifecycle(
    session_id: str, payload: WorkflowLifecycleUpdate, request: Request
) -> IncidentRecord | None:
    """Receive pause/resume/natural-completion lifecycle signals from Member 2."""
    return _get_service(request).update_workflow_lifecycle(session_id, payload)


@router.post("/incidents/{incident_id}/recover", response_model=RecoveryResponse)
def recover_incident(
    incident_id: str, payload: RecoveryRequest, request: Request
) -> RecoveryResponse:
    """Restore a suspended session after authorized human review and least-privilege check."""
    try:
        return _get_service(request).recover_incident(incident_id, payload)
    except RecoveryAuthorizationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except RecoveryValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.get("/sessions/{session_id}/decoys")
def list_session_decoys(session_id: str, request: Request) -> list[dict]:
    """Audit endpoint for Member 4 listing decoy delivery metadata (no secrets)."""
    return _get_service(request).repository.list_decoy_deliveries(session_id)
