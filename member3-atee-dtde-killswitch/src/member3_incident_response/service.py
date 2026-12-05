"""Facade coordinating ATEE, DTDE, Kill Switch, Recovery, and persistence."""

from __future__ import annotations

from datetime import datetime

from member3_incident_response.atee import (
    ATEEMonitorScheduler,
    ATEETracker,
    EventCorrelator,
)
from member3_incident_response.config import Settings
from member3_incident_response.dtde import DTDEEngine, DecoyStore
from member3_incident_response.killswitch import (
    KillSwitchManager,
    RecoveryManager,
    SessionLifecycleHook,
)
from member3_incident_response.schemas import (
    ActionEnvelope,
    DTDERequest,
    DTDEResponse,
    Decision,
    DetectionProcessingResult,
    GatewayDetectionEvent,
    IncidentEventLog,
    IncidentRecord,
    RecoveryRequest,
    RecoveryResponse,
    SessionActionCheckResponse,
    SessionExecutionState,
    SuspendSessionRequest,
    WorkflowLifecycleUpdate,
)
from member3_incident_response.storage import IncidentRepository


class IncidentResponseService:
    """High-level boundary for Member 03 incident-response operations."""

    def __init__(
        self,
        settings: Settings | None = None,
        lifecycle_hook: SessionLifecycleHook | None = None,
    ) -> None:
        self.settings = settings or Settings.from_env()
        self.repository = IncidentRepository(self.settings.sqlite_path)
        self.decoy_store = DecoyStore()
        self.dtde = DTDEEngine(
            repository=self.repository,
            settings=self.settings,
            store=self.decoy_store,
        )
        self.kill_switch = KillSwitchManager(
            repository=self.repository,
            lifecycle_hook=lifecycle_hook,
        )
        self.recovery = RecoveryManager(
            repository=self.repository,
            settings=self.settings,
            lifecycle_hook=lifecycle_hook,
        )
        self.tracker = ATEETracker(
            repository=self.repository,
            settings=self.settings,
            correlator=EventCorrelator(),
        )
        self.tracker.set_suspension_callback(self._handle_second_strike_suspension)
        self.scheduler = ATEEMonitorScheduler(
            tracker=self.tracker,
            check_interval_seconds=self.settings.atee_check_interval_seconds,
        )

    def _handle_second_strike_suspension(
        self, session_id: str, workflow_id: str, incident_id: str, reason: str
    ) -> None:
        self.kill_switch.suspend_session(
            session_id=session_id,
            workflow_id=workflow_id,
            incident_id=incident_id,
            reason=reason,
            requested_by="atee-second-strike",
        )

    def attach_lifecycle_hook(self, hook: SessionLifecycleHook) -> None:
        """Attach Member 2's session lifecycle implementation."""
        self.kill_switch.set_lifecycle_hook(hook)
        self.recovery.set_lifecycle_hook(hook)

    def process_gateway_detection(
        self, event: GatewayDetectionEvent
    ) -> DetectionProcessingResult:
        """Ingest a gateway detection, run ATEE correlation/escalation, and evaluate DTDE."""
        env = event.envelope
        preflight = self.kill_switch.check_action_allowed(env)
        if preflight.suspended:
            incident, correlated, suspended_now = self.tracker.record_detection(event)
            return DetectionProcessingResult(
                incident=incident,
                strike_recorded=incident.strike_count,
                correlated_with_existing=correlated,
                session_suspended=True,
                action_decision=Decision.DENY,
                dtde_response=None,
                message="Session already suspended by kill switch; action denied.",
            )

        incident, correlated, suspended_now = self.tracker.record_detection(event)

        if suspended_now:
            return DetectionProcessingResult(
                incident=incident,
                strike_recorded=incident.strike_count,
                correlated_with_existing=correlated,
                session_suspended=True,
                action_decision=Decision.DENY,
                dtde_response=None,
                message=(
                    f"Strike {incident.strike_count} triggered forced session suspension "
                    f"for session '{env.session_id}'."
                ),
            )

        dtde_response: DTDEResponse | None = None
        action_decision = event.gateway_decision
        if event.gateway_decision == Decision.DENY and event.policy_allows_decoy:
            dtde_response = self.dtde.evaluate(
                DTDERequest(
                    envelope=env,
                    gateway_decision=event.gateway_decision,
                    policy_allows_decoy=event.policy_allows_decoy,
                    policy_rule_id=event.rule_id,
                    decoy_type=event.decoy_type_hint,
                    incident_id=incident.incident_id,
                )
            )
            action_decision = dtde_response.decision

        return DetectionProcessingResult(
            incident=incident,
            strike_recorded=incident.strike_count,
            correlated_with_existing=correlated,
            session_suspended=False,
            action_decision=action_decision,
            dtde_response=dtde_response,
            message=(
                f"Strike {incident.strike_count} recorded; ATEE monitoring active "
                f"in phase {incident.monitoring_phase.value}."
            ),
        )

    def evaluate_dtde(self, request: DTDERequest) -> DTDEResponse:
        return self.dtde.evaluate(request)

    def check_session_action(
        self, envelope: ActionEnvelope
    ) -> SessionActionCheckResponse:
        return self.kill_switch.check_action_allowed(envelope)

    def suspend_session(
        self, session_id: str, request: SuspendSessionRequest
    ) -> SessionExecutionState:
        return self.kill_switch.suspend_session(
            session_id=session_id,
            workflow_id=request.workflow_id,
            incident_id=request.incident_id,
            reason=request.reason,
            requested_by=request.requested_by,
        )

    def recover_incident(
        self, incident_id: str, request: RecoveryRequest
    ) -> RecoveryResponse:
        return self.recovery.recover_incident(incident_id=incident_id, request=request)

    def update_workflow_lifecycle(
        self,
        session_id: str,
        update: WorkflowLifecycleUpdate,
        now: datetime | None = None,
    ) -> IncidentRecord | None:
        return self.tracker.update_workflow_status(
            workflow_id=update.workflow_id,
            session_id=session_id,
            status=update.status,
            reason=update.reason,
            now=now,
        )

    def get_incident(self, incident_id: str) -> IncidentRecord | None:
        return self.repository.get_incident(incident_id)

    def list_incidents(
        self,
        session_id: str | None = None,
        workflow_id: str | None = None,
        active_only: bool = False,
    ) -> list[IncidentRecord]:
        return self.repository.list_incidents(
            session_id=session_id,
            workflow_id=workflow_id,
            active_only=active_only,
        )

    def list_incident_events(self, incident_id: str) -> list[IncidentEventLog]:
        return self.repository.list_events(incident_id)

    def get_session_state(self, session_id: str) -> SessionExecutionState | None:
        return self.kill_switch.get_session_state(session_id)

    def close(self) -> None:
        self.repository.close()
