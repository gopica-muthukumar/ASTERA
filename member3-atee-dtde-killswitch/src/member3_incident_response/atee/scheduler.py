"""Background asyncio monitoring worker for ATEE periodic checks."""

from __future__ import annotations

import asyncio
import contextlib
import logging

from member3_incident_response.atee.tracker import ATEETracker

logger = logging.getLogger(__name__)


class ATEEMonitorScheduler:
    """Runs deterministic ATEE monitoring checks outside the LLM context."""

    def __init__(self, tracker: ATEETracker, check_interval_seconds: float) -> None:
        if check_interval_seconds <= 0:
            raise ValueError("check_interval_seconds must be > 0")
        self._tracker = tracker
        self._interval = check_interval_seconds
        self._task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None

    @property
    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def start(self) -> None:
        """Start the periodic monitoring loop if not already active."""
        if self.is_running:
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._run_loop(), name="atee-monitor-worker")

    async def stop(self) -> None:
        """Gracefully stop the background monitoring worker."""
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        self._stop_event = None

    async def _run_loop(self) -> None:
        assert self._stop_event is not None
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self._interval)
            except asyncio.TimeoutError:
                try:
                    self._tracker.run_monitoring_tick()
                except Exception:
                    logger.exception("ATEE monitoring tick failed")
