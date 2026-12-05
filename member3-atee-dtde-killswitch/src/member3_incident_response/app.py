"""FastAPI application factory with lifespan-managed ATEE background worker."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI

from member3_incident_response import __version__
from member3_incident_response.api import router
from member3_incident_response.config import Settings
from member3_incident_response.killswitch import SessionLifecycleHook
from member3_incident_response.mocks import MockOrchestratorStub
from member3_incident_response.service import IncidentResponseService


def create_app(
    settings: Settings | None = None,
    lifecycle_hook: SessionLifecycleHook | None = None,
) -> FastAPI:
    """Create configured FastAPI app for Member 03."""
    resolved_settings = settings or Settings.from_env()
    hook = lifecycle_hook or MockOrchestratorStub()
    service = IncidentResponseService(
        settings=resolved_settings,
        lifecycle_hook=hook,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if resolved_settings.atee_start_background_worker:
            await service.scheduler.start()
        try:
            yield
        finally:
            await service.scheduler.stop()
            service.close()

    app = FastAPI(
        title="Live Security Guard — Member 03 (ATEE + DTDE + Kill Switch & Recovery)",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.incident_service = service
    app.include_router(router)

    @app.get("/health", tags=["health"])
    def health() -> dict[str, object]:
        return {
            "status": "ok",
            "module": "member3-atee-dtde-killswitch",
            "version": __version__,
            "scheduler_running": service.scheduler.is_running,
        }

    return app


app = create_app()
