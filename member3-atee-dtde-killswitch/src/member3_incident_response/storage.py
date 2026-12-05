"""SQLite persistence layer for Member 03 (structured for PostgreSQL adoption).

All timestamps are stored as UTC ISO-8601 strings and all free-form payloads
are redacted prior to persistence.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from member3_incident_response.redaction import parse_utc_iso, redact_value, to_utc_iso
from member3_incident_response.schemas import (
    DecoyDeliveryMetadata,
    DecoyType,
    Decision,
    IncidentEventLog,
    IncidentRecord,
    MonitoringPhase,
    SessionExecutionState,
    WorkflowStatus,
)


def _json_dumps(value: Any) -> str:
    return json.dumps(redact_value(value), sort_keys=True)


def _parse_optional_dt(raw: str | None) -> datetime | None:
    return parse_utc_iso(raw) if raw else None


class IncidentRepository:
    """Thread-safe SQLite repository for incidents, audit events, decoys, and sessions."""

    def __init__(self, sqlite_path: str) -> None:
        self._sqlite_path = sqlite_path
        self._lock = threading.RLock()
        self._memory_conn: sqlite3.Connection | None = None

        if sqlite_path == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._memory_conn.row_factory = sqlite3.Row
        else:
            parent = Path(sqlite_path).parent
            if str(parent) not in {"", "."}:
                parent.mkdir(parents=True, exist_ok=True)

        self._initialize_schema()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if self._memory_conn is not None:
                conn = self._memory_conn
                try:
                    yield conn
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
            else:
                conn = sqlite3.connect(self._sqlite_path, check_same_thread=False)
                conn.row_factory = sqlite3.Row
                try:
                    conn.execute("PRAGMA journal_mode=WAL;")
                    conn.execute("PRAGMA foreign_keys=ON;")
                    yield conn
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
                finally:
                    conn.close()

    def close(self) -> None:
        """Close persistent in-memory connection when shutting down."""
        with self._lock:
            if self._memory_conn is not None:
                self._memory_conn.close()
                self._memory_conn = None

    def _initialize_schema(self) -> None:
        with self._connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    workflow_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    first_incident_at TEXT NOT NULL,
                    strike_count INTEGER NOT NULL,
                    monitoring_phase TEXT NOT NULL,
                    workflow_status TEXT NOT NULL,
                    last_related_event_json TEXT,
                    evidence_refs_json TEXT NOT NULL,
                    correlated_tools_json TEXT NOT NULL,
                    correlated_connectors_json TEXT NOT NULL,
                    correlated_resources_json TEXT NOT NULL,
                    last_checked_at TEXT,
                    check_count INTEGER NOT NULL DEFAULT 0,
                    intensive_until TEXT NOT NULL,
                    extended_until TEXT NOT NULL,
                    closed_at TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_workflow_session
                    ON incidents (workflow_id, session_id);

                CREATE INDEX IF NOT EXISTS idx_incidents_phase
                    ON incidents (monitoring_phase);

                CREATE TABLE IF NOT EXISTS incident_events (
                    event_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    strike_number INTEGER,
                    decision TEXT,
                    summary_json TEXT NOT NULL,
                    evidence_ref TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_incident
                    ON incident_events (incident_id, created_at);

                CREATE TABLE IF NOT EXISTS session_states (
                    session_id TEXT PRIMARY KEY,
                    workflow_id TEXT NOT NULL,
                    suspended INTEGER NOT NULL,
                    scheduling_enabled INTEGER NOT NULL,
                    revoked_capabilities_json TEXT NOT NULL,
                    allowed_tools_json TEXT NOT NULL,
                    max_scope TEXT,
                    rejected_action_count INTEGER NOT NULL DEFAULT 0,
                    in_flight_cancelled INTEGER NOT NULL DEFAULT 0,
                    suspended_at TEXT,
                    recovered_at TEXT,
                    recovery_reviewer TEXT,
                    suspension_reason TEXT
                );

                CREATE TABLE IF NOT EXISTS decoy_deliveries (
                    delivery_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    incident_id TEXT,
                    session_id TEXT NOT NULL,
                    decoy_id TEXT NOT NULL,
                    decoy_version TEXT NOT NULL,
                    decoy_type TEXT NOT NULL,
                    policy_rule_id TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    delivered_at TEXT NOT NULL
                );
                """
            )

    def _row_to_incident(self, row: sqlite3.Row) -> IncidentRecord:
        last_event_raw = row["last_related_event_json"]
        return IncidentRecord(
            incident_id=row["incident_id"],
            workflow_id=row["workflow_id"],
            session_id=row["session_id"],
            first_incident_at=parse_utc_iso(row["first_incident_at"]),
            strike_count=row["strike_count"],
            monitoring_phase=MonitoringPhase(row["monitoring_phase"]),
            workflow_status=WorkflowStatus(row["workflow_status"]),
            last_related_event=json.loads(last_event_raw) if last_event_raw else None,
            evidence_refs=json.loads(row["evidence_refs_json"]),
            correlated_tools=json.loads(row["correlated_tools_json"]),
            correlated_connectors=json.loads(row["correlated_connectors_json"]),
            correlated_resources=json.loads(row["correlated_resources_json"]),
            last_checked_at=_parse_optional_dt(row["last_checked_at"]),
            check_count=row["check_count"],
            intensive_until=parse_utc_iso(row["intensive_until"]),
            extended_until=parse_utc_iso(row["extended_until"]),
            closed_at=_parse_optional_dt(row["closed_at"]),
            updated_at=parse_utc_iso(row["updated_at"]),
        )

    def upsert_incident(self, incident: IncidentRecord) -> IncidentRecord:
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, workflow_id, session_id, first_incident_at,
                    strike_count, monitoring_phase, workflow_status,
                    last_related_event_json, evidence_refs_json,
                    correlated_tools_json, correlated_connectors_json,
                    correlated_resources_json, last_checked_at, check_count,
                    intensive_until, extended_until, closed_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    strike_count = excluded.strike_count,
                    monitoring_phase = excluded.monitoring_phase,
                    workflow_status = excluded.workflow_status,
                    last_related_event_json = excluded.last_related_event_json,
                    evidence_refs_json = excluded.evidence_refs_json,
                    correlated_tools_json = excluded.correlated_tools_json,
                    correlated_connectors_json = excluded.correlated_connectors_json,
                    correlated_resources_json = excluded.correlated_resources_json,
                    last_checked_at = excluded.last_checked_at,
                    check_count = excluded.check_count,
                    intensive_until = excluded.intensive_until,
                    extended_until = excluded.extended_until,
                    closed_at = excluded.closed_at,
                    updated_at = excluded.updated_at
                """,
                (
                    incident.incident_id,
                    incident.workflow_id,
                    incident.session_id,
                    to_utc_iso(incident.first_incident_at),
                    incident.strike_count,
                    incident.monitoring_phase.value,
                    incident.workflow_status.value,
                    _json_dumps(incident.last_related_event)
                    if incident.last_related_event is not None
                    else None,
                    _json_dumps(incident.evidence_refs),
                    _json_dumps(incident.correlated_tools),
                    _json_dumps(incident.correlated_connectors),
                    _json_dumps(incident.correlated_resources),
                    to_utc_iso(incident.last_checked_at)
                    if incident.last_checked_at is not None
                    else None,
                    incident.check_count,
                    to_utc_iso(incident.intensive_until),
                    to_utc_iso(incident.extended_until),
                    to_utc_iso(incident.closed_at)
                    if incident.closed_at is not None
                    else None,
                    to_utc_iso(incident.updated_at),
                ),
            )
        return incident

    def get_incident(self, incident_id: str) -> IncidentRecord | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        return self._row_to_incident(row) if row else None

    def get_active_incident_for_session(
        self, workflow_id: str, session_id: str
    ) -> IncidentRecord | None:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM incidents
                WHERE workflow_id = ?
                  AND session_id = ?
                  AND workflow_status != ?
                ORDER BY first_incident_at DESC
                LIMIT 1
                """,
                (workflow_id, session_id, WorkflowStatus.COMPLETED.value),
            ).fetchone()
        return self._row_to_incident(row) if row else None

    def list_incidents(
        self,
        session_id: str | None = None,
        workflow_id: str | None = None,
        active_only: bool = False,
    ) -> list[IncidentRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if workflow_id:
            clauses.append("workflow_id = ?")
            params.append(workflow_id)
        if active_only:
            clauses.append("workflow_status != ?")
            params.append(WorkflowStatus.COMPLETED.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM incidents {where_sql} ORDER BY first_incident_at DESC",
                tuple(params),
            ).fetchall()
        return [self._row_to_incident(row) for row in rows]

    def append_event(self, event: IncidentEventLog) -> IncidentEventLog:
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO incident_events (
                    event_id, incident_id, workflow_id, session_id,
                    event_type, strike_number, decision, summary_json,
                    evidence_ref, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.incident_id,
                    event.workflow_id,
                    event.session_id,
                    event.event_type,
                    event.strike_number,
                    event.decision.value if event.decision else None,
                    _json_dumps(event.summary),
                    event.evidence_ref,
                    to_utc_iso(event.created_at),
                ),
            )
        return event

    def list_events(self, incident_id: str) -> list[IncidentEventLog]:
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM incident_events
                WHERE incident_id = ?
                ORDER BY created_at ASC
                """,
                (incident_id,),
            ).fetchall()
        return [
            IncidentEventLog(
                event_id=row["event_id"],
                incident_id=row["incident_id"],
                workflow_id=row["workflow_id"],
                session_id=row["session_id"],
                event_type=row["event_type"],
                strike_number=row["strike_number"],
                decision=Decision(row["decision"]) if row["decision"] else None,
                summary=json.loads(row["summary_json"]),
                evidence_ref=row["evidence_ref"],
                created_at=parse_utc_iso(row["created_at"]),
            )
            for row in rows
        ]

    def upsert_session_state(
        self, state: SessionExecutionState
    ) -> SessionExecutionState:
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO session_states (
                    session_id, workflow_id, suspended, scheduling_enabled,
                    revoked_capabilities_json, allowed_tools_json, max_scope,
                    rejected_action_count, in_flight_cancelled, suspended_at,
                    recovered_at, recovery_reviewer, suspension_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    workflow_id = excluded.workflow_id,
                    suspended = excluded.suspended,
                    scheduling_enabled = excluded.scheduling_enabled,
                    revoked_capabilities_json = excluded.revoked_capabilities_json,
                    allowed_tools_json = excluded.allowed_tools_json,
                    max_scope = excluded.max_scope,
                    rejected_action_count = excluded.rejected_action_count,
                    in_flight_cancelled = excluded.in_flight_cancelled,
                    suspended_at = excluded.suspended_at,
                    recovered_at = excluded.recovered_at,
                    recovery_reviewer = excluded.recovery_reviewer,
                    suspension_reason = excluded.suspension_reason
                """,
                (
                    state.session_id,
                    state.workflow_id,
                    int(state.suspended),
                    int(state.scheduling_enabled),
                    _json_dumps(state.revoked_capabilities),
                    _json_dumps(state.allowed_tools),
                    state.max_scope,
                    state.rejected_action_count,
                    int(state.in_flight_cancelled),
                    to_utc_iso(state.suspended_at) if state.suspended_at else None,
                    to_utc_iso(state.recovered_at) if state.recovered_at else None,
                    state.recovery_reviewer,
                    redact_value(state.suspension_reason),
                ),
            )
        return state

    def get_session_state(self, session_id: str) -> SessionExecutionState | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM session_states WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        if not row:
            return None
        return SessionExecutionState(
            session_id=row["session_id"],
            workflow_id=row["workflow_id"],
            suspended=bool(row["suspended"]),
            scheduling_enabled=bool(row["scheduling_enabled"]),
            revoked_capabilities=json.loads(row["revoked_capabilities_json"]),
            allowed_tools=json.loads(row["allowed_tools_json"]),
            max_scope=row["max_scope"],
            rejected_action_count=row["rejected_action_count"],
            in_flight_cancelled=bool(row["in_flight_cancelled"]),
            suspended_at=_parse_optional_dt(row["suspended_at"]),
            recovered_at=_parse_optional_dt(row["recovered_at"]),
            recovery_reviewer=row["recovery_reviewer"],
            suspension_reason=row["suspension_reason"],
        )

    def record_decoy_delivery(
        self,
        *,
        request_id: str,
        incident_id: str | None,
        session_id: str,
        metadata: DecoyDeliveryMetadata,
    ) -> None:
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO decoy_deliveries (
                    request_id, incident_id, session_id, decoy_id, decoy_version,
                    decoy_type, policy_rule_id, content_sha256, delivered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    incident_id,
                    session_id,
                    metadata.decoy_id,
                    metadata.decoy_version,
                    metadata.decoy_type.value,
                    metadata.policy_rule_id,
                    metadata.content_sha256,
                    to_utc_iso(metadata.delivered_at),
                ),
            )

    def list_decoy_deliveries(self, session_id: str) -> list[dict[str, Any]]:
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT request_id, incident_id, session_id, decoy_id, decoy_version,
                       decoy_type, policy_rule_id, content_sha256, delivered_at
                FROM decoy_deliveries
                WHERE session_id = ?
                ORDER BY delivered_at ASC
                """,
                (session_id,),
            ).fetchall()
        return [
            {
                "request_id": row["request_id"],
                "incident_id": row["incident_id"],
                "session_id": row["session_id"],
                "decoy_id": row["decoy_id"],
                "decoy_version": row["decoy_version"],
                "decoy_type": DecoyType(row["decoy_type"]).value,
                "policy_rule_id": row["policy_rule_id"],
                "content_sha256": row["content_sha256"],
                "delivered_at": row["delivered_at"],
            }
            for row in rows
        ]
