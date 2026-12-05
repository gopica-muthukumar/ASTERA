"""SQLite persistence structured for straightforward PostgreSQL adoption.

Stores task execution records and paused REQUIRE_APPROVAL states with UTC
timestamps and mandatory secret redaction prior to persistence.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from agent_module.redaction import redact_secrets, redact_text, utc_now_iso


class TaskStateStore:
    """DAO for Member 02 agent tasks and paused approval workflows."""

    def __init__(self, database_url: str = "sqlite:///./agent_state.db") -> None:
        self._db_path = self._parse_sqlite_path(database_url)
        self._memory_conn: sqlite3.Connection | None = None
        if self._db_path == ":memory:":
            self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._memory_conn.row_factory = sqlite3.Row
        self._init_schema()

    @staticmethod
    def _parse_sqlite_path(database_url: str) -> str:
        if database_url == "sqlite:///:memory:":
            return ":memory:"
        if database_url.startswith("sqlite:///"):
            raw = database_url.removeprefix("sqlite:///")
            Path(raw).parent.mkdir(parents=True, exist_ok=True)
            return raw
        raise ValueError(
            "MVP persistence currently supports sqlite:/// URLs; "
            "swap DAO connection factory for PostgreSQL deployment."
        )

    def _connect(self) -> sqlite3.Connection:
        if self._memory_conn is not None:
            return self._memory_conn
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_tasks (
                    task_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    tenant_id TEXT NOT NULL DEFAULT 'tenant_alpha',
                    status TEXT NOT NULL,
                    pending_approval_id TEXT,
                    pending_request_id TEXT,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()
        finally:
            if self._memory_conn is None:
                conn.close()

    def save_task(
        self,
        *,
        task_id: str,
        session_id: str,
        principal: str,
        status: str,
        pending_approval_id: str | None,
        pending_request_id: str | None,
        payload: dict[str, Any],
    ) -> None:
        """Persist redacted task state using UTC timestamps."""
        now_iso = utc_now_iso()
        redacted_payload = redact_secrets(payload)
        serialized = json.dumps(redacted_payload, default=str)

        conn = self._connect()
        try:
            existing = conn.execute(
                "SELECT created_at FROM agent_tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            created_at = existing["created_at"] if existing else now_iso

            conn.execute(
                """
                INSERT INTO agent_tasks (
                    task_id, session_id, principal, tenant_id, status,
                    pending_approval_id, pending_request_id,
                    payload_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    status = excluded.status,
                    pending_approval_id = excluded.pending_approval_id,
                    pending_request_id = excluded.pending_request_id,
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (
                    redact_text(task_id),
                    redact_text(session_id),
                    redact_text(principal),
                    "tenant_alpha",
                    status,
                    pending_approval_id,
                    pending_request_id,
                    serialized,
                    created_at,
                    now_iso,
                ),
            )
            conn.commit()
        finally:
            if self._memory_conn is None:
                conn.close()

    def close(self) -> None:
        """Close persistent in-memory SQLite connection if open."""
        if self._memory_conn is not None:
            self._memory_conn.close()
            self._memory_conn = None

    def __del__(self) -> None:
        self.close()

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        """Retrieve a persisted redacted task record by task_id."""
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM agent_tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
        finally:
            if self._memory_conn is None:
                conn.close()
        if row is None:
            return None
        return {
            "task_id": row["task_id"],
            "session_id": row["session_id"],
            "principal": row["principal"],
            "status": row["status"],
            "pending_approval_id": row["pending_approval_id"],
            "pending_request_id": row["pending_request_id"],
            "payload": json.loads(row["payload_json"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
