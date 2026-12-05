"""STUB FOR MEMBER 2: Replace with real Member 2 Agent/Session Orchestrator when merged."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class MockSessionRuntime:
    """In-memory representation of an orchestrator-managed agent session."""

    session_id: str
    scheduling_enabled: bool = True
    queued_actions: list[str] = field(default_factory=list)
    active_capabilities: list[str] = field(
        default_factory=lambda: ["cap:file.read", "cap:email.send", "cap:database.query"]
    )
    revoked_capabilities: list[str] = field(default_factory=list)
    in_flight_active: bool = True
    in_flight_cancelled: bool = False
    clean_context_id: str | None = None
    allowed_tools: list[str] = field(
        default_factory=lambda: ["file.read", "email.send", "database.query"]
    )
    max_scope: str = "standard"


class MockOrchestratorStub:
    """Implements SessionLifecycleHook for local integration and testing."""

    def __init__(self) -> None:
        self.sessions: dict[str, MockSessionRuntime] = {}

    def ensure_session(
        self,
        session_id: str,
        queued_actions: list[str] | None = None,
        in_flight_active: bool = True,
    ) -> MockSessionRuntime:
        if session_id not in self.sessions:
            self.sessions[session_id] = MockSessionRuntime(
                session_id=session_id,
                queued_actions=list(queued_actions or []),
                in_flight_active=in_flight_active,
            )
        return self.sessions[session_id]

    def stop_scheduling(self, session_id: str) -> None:
        runtime = self.ensure_session(session_id)
        runtime.scheduling_enabled = False

    def reject_queued_actions(self, session_id: str) -> int:
        runtime = self.ensure_session(session_id)
        count = len(runtime.queued_actions)
        runtime.queued_actions.clear()
        return count

    def revoke_capabilities(self, session_id: str) -> list[str]:
        runtime = self.ensure_session(session_id)
        revoked = list(runtime.active_capabilities)
        runtime.revoked_capabilities.extend(
            cap for cap in revoked if cap not in runtime.revoked_capabilities
        )
        runtime.active_capabilities.clear()
        return revoked

    def cancel_inflight(self, session_id: str) -> bool:
        runtime = self.ensure_session(session_id)
        if runtime.in_flight_active:
            runtime.in_flight_active = False
            runtime.in_flight_cancelled = True
            return True
        return False

    def restore_clean_context(
        self,
        session_id: str,
        clean_context_id: str,
        allowed_tools: list[str],
        max_scope: str,
    ) -> None:
        runtime = self.ensure_session(session_id)
        runtime.scheduling_enabled = True
        runtime.clean_context_id = clean_context_id
        runtime.allowed_tools = list(allowed_tools)
        runtime.active_capabilities = [f"cap:{tool}" for tool in allowed_tools]
        runtime.max_scope = max_scope
        runtime.in_flight_cancelled = False
