"""FastAPI HTTP interface for Member 02 (with stdlib fallback for offline testing)."""

from __future__ import annotations

import asyncio
import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from pydantic import BaseModel, Field

from agent_module.config import Settings, get_settings
from agent_module.gateway_client import GatewayClient, HttpGatewayClient, LocalGatewayStub
from agent_module.orchestrator import (
    AgentOrchestrator,
    AgentRunRequest,
    AgentRunResult,
    DeterministicDemoPlanner,
    ModelPlanner,
    OpenAICompatiblePlanner,
)
from agent_module.redaction import redact_secrets, utc_now_iso
from agent_module.storage import TaskStateStore
from agent_module.threat_detector import ThreatDetector
from contracts import Decision, RiskSignal

try:
    from fastapi import FastAPI, Header, HTTPException
except ImportError:  # pragma: no cover - offline fallback when fastapi is not installed
    FastAPI = None  # type: ignore[assignment]
    Header = None  # type: ignore[assignment]
    HTTPException = None  # type: ignore[assignment]


class ThreatScanRequest(BaseModel):
    """Standalone threat scan request payload."""

    text: str = Field(..., min_length=1)
    source_id: str | None = None
    source_type: str | None = None


class ThreatScanResponse(BaseModel):
    """Advisory threat signals detected in inspected text."""

    signals: list[RiskSignal]
    high_or_critical_count: int
    scanned_at: str


class StubApprovalResolveRequest(BaseModel):
    """Request body for resolving a pending approval on LocalGatewayStub in demo mode."""

    decision: Decision
    reason: str = "Resolved via demo endpoint."


class AgentService:
    """Framework-independent application service backing FastAPI and fallback HTTP routes."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        gateway_client: GatewayClient | None = None,
        planner: ModelPlanner | None = None,
        store: TaskStateStore | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.detector = ThreatDetector()
        self.store = store or TaskStateStore(self.settings.database_url)

        if gateway_client is not None:
            self.gateway: GatewayClient = gateway_client
        elif self.settings.use_local_gateway_stub:
            self.gateway = LocalGatewayStub(dtde_enabled=self.settings.dtde_enabled)
        else:
            self.gateway = HttpGatewayClient(
                base_url=self.settings.gateway_base_url,
                timeout_seconds=self.settings.gateway_timeout_seconds,
                bearer_token=self.settings.gateway_bearer_token or None,
                member1_api=True,
            )

        if planner is not None:
            self.planner: ModelPlanner = planner
        elif self.settings.planner_mode == "openai_compatible":
            self.planner = OpenAICompatiblePlanner(
                base_url=self.settings.llm_base_url,
                model=self.settings.llm_model,
                api_key=self.settings.llm_api_key,
                timeout_seconds=self.settings.llm_timeout_seconds,
            )
        else:
            self.planner = DeterministicDemoPlanner()

        self.orchestrator = AgentOrchestrator(
            gateway_client=self.gateway,
            threat_detector=self.detector,
            planner=self.planner,
            store=self.store,
            agent_id=self.settings.agent_id,
            dtde_enabled=self.settings.dtde_enabled,
        )

    def resolve_principal(self, header_principal: str | None) -> str:
        """Resolve principal: only trust header in explicit local stub test mode; otherwise use configured server identity."""
        if self.settings.use_local_gateway_stub and header_principal and header_principal.strip():
            return header_principal.strip()
        return self.settings.default_principal

    def health(self) -> dict[str, Any]:
        """Health check payload."""
        return {
            "status": "ok",
            "module": "member-02-agent-threat-detection",
            "gateway_mode": "local_stub" if isinstance(self.gateway, LocalGatewayStub) else "http",
            "dtde_enabled": self.settings.dtde_enabled,
            "planner_mode": self.settings.planner_mode,
            "timestamp": utc_now_iso(),
        }

    async def run_task(
        self,
        request: AgentRunRequest,
        *,
        authenticated_principal: str | None = None,
    ) -> AgentRunResult:
        """Run an agent task with server-resolved principal."""
        principal = self.resolve_principal(authenticated_principal)
        return await self.orchestrator.run_task(request, authenticated_principal=principal)

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        """Fetch redacted task state."""
        return self.store.get_task(task_id)

    async def resume_task(self, task_id: str) -> AgentRunResult:
        """Poll gateway approval outcome and resume a paused task."""
        return await self.orchestrator.resume_task(task_id)

    def scan_threat(self, request: ThreatScanRequest) -> ThreatScanResponse:
        """Run deterministic advisory threat scan on supplied text."""
        signals = self.detector.scan_text(
            request.text,
            source_id=request.source_id,
            source_type=request.source_type,
        )
        severe = sum(1 for s in signals if s.severity in ("HIGH", "CRITICAL"))
        return ThreatScanResponse(
            signals=signals,
            high_or_critical_count=severe,
            scanned_at=utc_now_iso(),
        )


def create_fastapi_app(service: AgentService | None = None) -> Any:
    """Create the FastAPI application when fastapi is installed."""
    if FastAPI is None:
        raise RuntimeError(
            "FastAPI is not installed in this Python environment. "
            "Install requirements.txt or run python -m agent_module.api for the fallback server."
        )

    svc = service or AgentService()
    app = FastAPI(
        title="Live Security Guard — Member 02 Agent & Threat Detection",
        version="0.1.0",
    )

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return svc.health()

    @app.post("/v1/agent/run", response_model=AgentRunResult)
    async def run_agent_task(
        payload: AgentRunRequest,
        x_authenticated_principal: str | None = Header(default=None),
    ) -> AgentRunResult:
        return await svc.run_task(
            payload,
            authenticated_principal=x_authenticated_principal,
        )

    @app.get("/v1/agent/tasks/{task_id}")
    async def get_agent_task(task_id: str) -> dict[str, Any]:
        record = svc.get_task(task_id)
        if record is None:
            raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
        return redact_secrets(record)

    @app.post("/v1/agent/tasks/{task_id}/resume", response_model=AgentRunResult)
    async def resume_agent_task(task_id: str) -> AgentRunResult:
        try:
            return await svc.resume_task(task_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/v1/threat/scan", response_model=ThreatScanResponse)
    async def scan_threat(payload: ThreatScanRequest) -> ThreatScanResponse:
        return svc.scan_threat(payload)

    @app.post("/v1/stub/approvals/{approval_id}/resolve")
    async def resolve_stub_approval(
        approval_id: str,
        payload: StubApprovalResolveRequest,
    ) -> dict[str, Any]:
        if not isinstance(svc.gateway, LocalGatewayStub):
            raise HTTPException(
                status_code=400,
                detail="Approval resolution helper is only available in local stub mode.",
            )
        try:
            res = svc.gateway.resolve_stub_approval(
                approval_id,
                decision=payload.decision,
                reason=payload.reason,
            )
            return res.model_dump(mode="json")
        except Exception as exc:  # pragma: no cover
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    return app


app = create_fastapi_app() if FastAPI is not None else None


def serve_fallback_http(
    host: str = "127.0.0.1",
    port: int = 8002,
    service: AgentService | None = None,
) -> ThreadingHTTPServer:
    """Start a lightweight stdlib HTTP server when FastAPI/Uvicorn are unavailable."""
    svc = service or AgentService()

    class _Handler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, body: Any) -> None:
            encoded = json.dumps(redact_secrets(body), default=str).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(HTTPStatus.OK, svc.health())
                return
            if self.path.startswith("/v1/agent/tasks/"):
                task_id = self.path.removeprefix("/v1/agent/tasks/").strip("/")
                record = svc.get_task(task_id)
                if record is None:
                    self._send_json(HTTPStatus.NOT_FOUND, {"detail": "Task not found."})
                    return
                self._send_json(HTTPStatus.OK, record)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"detail": "Not found."})

        def do_POST(self) -> None:  # noqa: N802
            try:
                if self.path == "/v1/agent/run":
                    req = AgentRunRequest.model_validate(self._read_json())
                    principal = self.headers.get("X-Authenticated-Principal")
                    result = asyncio.run(svc.run_task(req, authenticated_principal=principal))
                    self._send_json(HTTPStatus.OK, result.model_dump(mode="json"))
                    return
                if self.path == "/v1/threat/scan":
                    req = ThreatScanRequest.model_validate(self._read_json())
                    self._send_json(HTTPStatus.OK, svc.scan_threat(req).model_dump(mode="json"))
                    return
                if self.path.startswith("/v1/agent/tasks/") and self.path.endswith("/resume"):
                    task_id = self.path.removeprefix("/v1/agent/tasks/").removesuffix("/resume").strip("/")
                    result = asyncio.run(svc.resume_task(task_id))
                    self._send_json(HTTPStatus.OK, result.model_dump(mode="json"))
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"detail": "Not found."})
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"detail": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"detail": str(exc)})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            return

    return ThreadingHTTPServer((host, port), _Handler)


if __name__ == "__main__":  # pragma: no cover
    server = serve_fallback_http()
    print("Serving Member 02 fallback HTTP API on http://127.0.0.1:8002")
    server.serve_forever()
